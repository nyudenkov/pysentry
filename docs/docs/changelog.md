---
sidebar_position: 5
---

# Changelog

## v0.5.1

This release labels malware, uses GitHub's severity level when an advisory has no CVSS score, and fixes several cases of missed vulnerabilities.

:::warning
Re-run your audits on this release. Some reports will grow, and a CI job that passed on v0.5.0 may fail.
:::

### ✨ New Features

#### Malware Label

OSV lists malicious packages under `MAL-` IDs without a severity. PySentry used to show them as `UNKNOWN`. The report now labels them and links to the OSV page:

```text
FAILING: 1 finding at or above 'medium', 1 malware — exit non-zero

MALWARE: telnyx 4.87.1 — https://osv.dev/vulnerability/MAL-2026-2254
```

A finding with a `MAL-` ID or alias always exits `1`, whatever `fail_on`, `fail_on_unknown` and `[groups.*]` say. Only `[ignore]` and the `--ignore*` flags change that. A malicious release that has only a PYSEC or GHSA record does not get the label.

JSON findings have a new `malware` field. In SARIF, malware is an `error` with `security-severity` 10.0.

#### Severity Levels From GitHub

When a GHSA record from OSV has no CVSS score, PySentry now uses the level GitHub assigned instead of `UNKNOWN`. A CVSS score from any source still takes priority.

This can change the exit code. With the default settings, an advisory that GitHub rates LOW no longer fails the run. With `--no-fail-on-unknown`, one at or above your `fail_on` now does.

#### `fail_on_unknown` Config Option

`--no-fail-on-unknown` now has a counterpart in the configuration file:

```toml
# .pysentry.toml
[defaults]
fail_on_unknown = false
```

With `false`, vulnerabilities of unknown severity are reported but do not fail the run. The default is `true`. Older versions do not support this option, so upgrade before you add it.

### ⚠️ Breaking Changes

#### Python 3.9 Is No Longer Supported

Wheels cover Python 3.10 to 3.15, including free-threaded 3.14t and 3.15t. Building from source needs Rust 1.88. Thanks to [@even-even](https://github.com/even-even) for [#179](https://github.com/nyudenkov/pysentry/pull/179).

#### Ignored IDs Stay in the Report

Findings matched by `--ignore`, `--ignore-while-no-fix` or the IDs in `[ignore]` used to disappear from the report. They are now listed as suppressed and counted in `total_vulnerabilities`, the same way as `[ignore].packages` since v0.5.0. They still never affect the exit code. In JSON, a suppressed finding has a `suppressed` field.

#### `--group` Rejects a `pylock.toml` Without Dependency Records

uv and pip export `pylock.toml` without the links between packages, so PySentry cannot tell what a group pulls in. Scan a `uv.lock` or `poetry.lock` instead, or export a `pylock.toml` with only the packages you want and scan it without `--group`.

### 🔧 Improvements

#### Empty Scans No Longer Look Clean

A scan that found no packages used to end with `✓ No vulnerabilities found!`. It now says what happened:

```text
NOTHING CHECKED: no packages were scanned
```

The exit code is still `0`, because a project can have no dependencies. JSON and SARIF have not changed.

#### Suppressed Findings Are Listed Last

The terminal and Markdown reports, including the GitHub Actions job summary, put suppressed findings after all active ones. The terminal prints them in gray. The order in JSON and SARIF has not changed.

#### The `FAILING` Line Names Each Reason

It used to count findings with unknown severity as "at or above" the threshold. The reasons are now counted apart:

```text
FAILING: 7 findings at or above 'critical', 52 with unknown severity — exit non-zero
```

In JSON, `failing.count` is still the total. The new `failing.unknown_count` and `failing.malware_count` are parts of it.

### 🐛 Bug Fixes

#### Only One Version of a Package Was Scanned

A lock file can pin several versions of one package, for example for different Python versions. PySentry scanned the first and dropped the rest. It now scans all of them in `uv.lock`, `poetry.lock`, `pylock.toml` and `Pipfile.lock`, and reports findings, fix suggestions and SARIF locations for each.

#### `pylock.toml` Parsing Follows PEP 751

PySentry found no packages in `pylock.toml` files exported by uv, pip and PDM. It now reads them.

#### uv Workspaces Lost Production Dependencies

Each member of a uv workspace lists its dependencies in its own `pyproject.toml`, and PySentry read only the root one. `--exclude-extra` could drop a vulnerable production package that a dev group also uses, `--direct-only` skipped what the members declare, and a lenient `[groups.*]` threshold could let a production finding pass. PySentry now takes the dependencies and groups of every member from `uv.lock`.

Without these options the findings are the same, but more of them are labelled `direct`. A `[groups.*]` threshold now also covers groups declared by members, so a finding that only such a group brings in can stop failing the run.

#### `--group` Skipped Packages Behind Nested Extras (uv.lock)

When `fastapi[standard]` asks for `uvicorn[standard]`, PySentry ignored the second extra and skipped the packages behind it. PySentry now follows an extra wherever something in the audited set requests it.

#### Advisories With Several Affected Ranges

An advisory can list more than one affected range. PySentry kept only the last range of a PyPA or OSV record and missed versions from the others. It now keeps every range.

#### Withdrawn Duplicates Hid Live Advisories

The PyPA database sometimes holds a live advisory and a withdrawn duplicate of it. When the duplicate came first, the finding vanished, even if OSV and PyPI both reported it. A withdrawn record now adds only its ID and aliases to the live one.

PySentry also reports advisories that PyPA has withdrawn but OSV or PyPI still serve. One known false positive comes with this: `langchain` up to 0.3.6 is flagged for CVE-2024-7774, which GitHub lists for the npm package. If it affects you, ignore it:

```bash
pysentry-rs --ignore CVE-2024-7774
```

#### PyPI and OSV Failures Looked Like Clean Scans

When PyPI or OSV did not answer, PySentry could report an incomplete result as a complete one. The source now fails, and the run exits `2`. When another source succeeded, `--no-fail-on-partial` lets the scan continue on it.

Before failing, PySentry retries dropped connections, and HTTP 500, 502 and 504 from PyPI and for single OSV advisories. The number of attempts follows `[http] max_retries`.

#### Later Releases Flagged Because of Invalid Upper Bounds

The PyPA database has upper bounds that are not valid Python versions, such as `2.10.0-NA`. PySentry ignored them and flagged every later release. It now uses the numeric part of the bound.

If you scan with `--sources pypa` alone, you may lose findings where the PyPA bound is out of date.

Resolves [#180](https://github.com/nyudenkov/pysentry/issues/180).

#### Smaller Fixes

- **Notices broke machine-readable output.** The feedback footer and update notices no longer follow a JSON, SARIF or Markdown report on stdout. GitHub Actions annotations are still printed there, so write the report to a file with `--output`.
- **Local builds missed exact matches.** `2.6.0+cu124` now counts as `2.6.0` when an advisory names `2.6.0` as an affected version.
- **Group thresholds loosened `pylock.toml` findings.** Without dependency records, a `[groups.*]` threshold can now only tighten the global `fail_on`, and PySentry prints a warning.
- **`affected_versions` in JSON.** Entries from PyPI now read `==<installed version>`, and an advisory with several ranges lists each of them.

:::note Known limitation
Packages installed from Git, a URL or a local file count as scanned, but PySentry does not check them against any database.
:::

## v0.5.0 "Policy"

This release is built around one thesis: **PySentry should never silently report less than it should.** It adds a small security-policy layer (per-group thresholds, package-wide ignores, an explicit partial-scan policy), fixes a silent OSV truncation, and ships a quality-of-life pass over the human and CI output.

### 🛡️ Security Policy & Completeness

#### Per-Group Fail Thresholds

You can now set a `fail_on` threshold per dependency group, overriding the global one for findings that reach that group (config-only; requires a group-aware lock file — `uv.lock`, `poetry.lock`, or `pylock.toml`):

```toml
[defaults]
fail_on = "medium"      # production default

[groups.dev]
fail_on = "critical"    # tolerate lower-severity advisories in dev-only deps
```

Thresholds resolve **strictest-wins per context**: a finding's effective threshold is the lowest across every context that reaches it. A group-only package takes its group threshold outright (so it can be *looser* than global — this is what lets a medium-severity dev-only advisory pass while production still fails on medium), while a package that also ships to production keeps the global `fail_on` as a floor a permissive group can only tighten. Closes [#151](https://github.com/nyudenkov/pysentry/issues/151).

#### Ignore an Entire Package

`[ignore].packages` suppresses every finding for the named packages — useful for first-party or internal packages you vendor. Names are compared with full PEP 503 normalization. Suppressed findings are **still reported** (tagged as suppressed in every format) but never trigger the non-zero exit:

```toml
[ignore]
packages = ["internal-first-party-lib"]
```

Closes [#149](https://github.com/nyudenkov/pysentry/issues/149).

#### Explicit Partial-Scan Policy

When a vulnerability source fails to fetch but at least one other succeeds, the scan is incomplete. PySentry now treats this as a first-class, **fail-closed** condition: by default the run prints its findings plus a partial-scan marker and exits `2`. Pass `--no-fail-on-partial` (or set `[sources].fail_on_partial = false`) to continue on the sources that succeeded. If every source fails, the run is always a hard error.

### 🔧 Improvements

#### OSV Pagination — No Silent Truncation

The OSV provider now follows every `next_page_token` page. Previously a package with many advisories could be silently truncated to the first page — a false negative. Correctness is prioritized over speed here: all pages are always collected.

#### Compact Output by Default

Human output is now **compact by default** — a summary plus a one-line table row per finding. Pass `--detailed` for the full descriptions, CVSS, and references (the previous intermediate "normal" level has been removed). JSON, SARIF, and Markdown output are unchanged.

#### "Why It Failed" and Suppression Summary Lines

The human, Markdown, and JSON reports now state *why* the run exits non-zero: how many findings met the effective `fail_on` threshold, and which threshold tripped. A separate line reports how many findings were suppressed by policy. This makes CI logs self-explanatory.

#### Smarter Fix Recommendation

For advisories fixed on multiple release lines, the recommended upgrade is now the **smallest version strictly greater than the installed one** (the least-disruptive safe upgrade) instead of an arbitrary branch. Backport-only advisories are noted as such.

#### Compact Job Summary in GitHub Actions

When running in GitHub Actions, PySentry writes a compact Markdown report to the run's job summary (scan counts, severity breakdown, policy/partial state, and a findings table). This is the primary results surface on pull requests, where the SARIF upload is now skipped by default — fork PRs get a read-only token that cannot upload to Code Scanning, and dependency findings do not map to a PR diff. Set `upload-sarif-on-pr: 'true'` to re-enable it for same-repo PRs.

## v0.4.9 "CI-native"

### ✨ New Features

#### First-Party GitHub Action

PySentry ships an official GitHub Action. It downloads the prebuilt release binary for the runner platform, verifies it against the release `SHA256SUMS`, runs the audit, and uploads a SARIF report to GitHub Code Scanning — findings appear in the repository Security tab and on pull requests:

```yaml
permissions:
  security-events: write

steps:
  - uses: actions/checkout@v4
  - uses: nyudenkov/pysentry@v0.4.9
    with:
      fail-on: high
```

Inputs map 1:1 to CLI flags (`path`, `fail-on`, `sources`, `format`, `output`, `ignore`, plus a raw `args` passthrough). The SARIF report is uploaded even when the audit fails, so findings always reach the Security tab before the job exits non-zero. See the [CI guide](/ci) — it also covers other CI systems.

#### `--service-url`: Custom OSV-Compatible Endpoint

Corporate and air-gapped environments can point the OSV provider at a self-hosted or mirrored OSV-compatible endpoint:

```bash
pysentry-rs --sources osv --service-url https://osv.internal.example.com
```

Only valid with `--sources osv`; also available as a config file option.

#### Distinct Exit Code for System Errors

Exit code `1` previously meant both "vulnerabilities found" and "the audit never ran". System errors (bad configuration, network failure, parse failure) now exit `2`; findings at or above the `--fail-on` threshold keep `1`. CI can gate on any non-zero exit as before, or handle the two cases separately.

### 🔧 Improvements

#### SARIF Reports Carry Line Numbers for Every Source

SARIF results previously included a source line only for `pyproject.toml` and `uv.lock`; every other project layout produced results GitHub Code Scanning could not anchor. Location scanning now covers everything the parsers read: `requirements.txt` (including multi-file audits), `poetry.lock`, `pylock.toml`, `Pipfile.lock`, `Pipfile`, and — inside `pyproject.toml` — extras and PEP 735 dependency groups.

#### Maintenance Checks Skip Non-Registry Dependencies

PEP 792 maintenance status checks no longer query PyPI for Git, path, and URL dependencies that cannot exist there — fewer wasted requests and no meaningless "not found" results.

#### Own Supply Chain Hardening

Release assets now ship with a `SHA256SUMS` file, verified by the GitHub Action before running the binary. The project's own `cargo audit` CI job is pinned and runs against a reviewed, commented ignore list, and `quinn-proto` was bumped to 0.11.15 (RUSTSEC-2026-0185).

#### OSV and PyPI Clients Identify Themselves

Both clients now send a `pysentry/{version}` user-agent, matching the rest of the codebase.

### 🐛 Bug Fixes

- **SARIF: multi-file requirements audits emitted a bogus URI.** Auditing several requirements files produced `artifactLocation.uri` values like `"requirements.txt, dev-requirements.txt"`; each finding now resolves to its own real file.
- **SARIF: substring package matching.** Location scanning could anchor `jinja2` to a `flask-jinja2` line; names are now compared through full PEP 503 normalization.
- **Advisory aliases were double-reported in single-source audits.** Aliased advisories (e.g. the same CVE under GHSA and PYSEC IDs) are collapsed into one finding.

## v0.4.7 "Hardening"

### ✨ New Features

#### PEP 723 Inline Script Metadata

PySentry can now audit single-file Python scripts that declare dependencies using PEP 723 inline metadata:

```python
# /// script
# dependencies = [
#   "requests==2.31.0",
#   "click==8.1.7",
# ]
# ///
```

Run PySentry directly against the script:

```bash
pysentry-rs script.py
```

Pinned dependencies are audited directly under `--no-resolver`; unpinned dependencies are resolved through the configured resolver when resolution is enabled. This makes PySentry work with modern `uv run script.py` style workflows without requiring a separate project directory.

Directory scans can also include PEP 723 scripts with `--include-scripts` or `[defaults] include_scripts = true`. Script-origin findings are marked with the script path in human output, for example `direct @ tools/audit.py`.

#### Transitive Findings Show Their Top-Level Dependency

Human output now explains why a vulnerable transitive package is present by showing the top-level dependency that pulled it in:

```text
urllib3 2.0.0 [transitive] (via requests)
```

For packages reachable from multiple direct dependencies, PySentry lists up to three roots and summarizes the rest. This is display-only context; it does not change matching, filtering, or exit-code behavior.

Supported lock formats are `uv.lock`, `poetry.lock`, and `pylock.toml` / `pylock.<name>.toml`. Formats without dependency edges, such as `Pipfile.lock` and resolved `requirements.txt`, continue to render as before.

#### Maintenance Cache TTL

PEP 792 maintenance status checks now have a configurable cache TTL:

```bash
pysentry-rs --maintenance-cache-ttl 6
```

```toml
# .pysentry.toml
[maintenance]
cache_ttl = 6
```

The default remains 1 hour. This is useful in CI environments that want fewer Simple API requests while still keeping archived, deprecated, and quarantined package status reasonably fresh.

### 🔧 Improvements

#### Alias-Aware Ignores and Unmatched Ignore Warnings

`--ignore` and `--ignore-while-no-fix` now match both the advisory's primary ID and its aliases. Ignoring a CVE now works even when the provider's canonical advisory ID is a GHSA or PYSEC ID:

```bash
pysentry-rs --ignore CVE-2024-12345
```

PySentry also logs a warning when an ignore ID did not match any advisory during the run. This catches typoed suppressions that previously looked active but did nothing.

#### Unknown Config Fields Are Rejected

Configuration files now reject unknown keys instead of silently ignoring them. A typo like `formatt = "json"` now fails validation rather than leaving `format` at its default.

This applies to `.pysentry.toml` and `[tool.pysentry]` in `pyproject.toml`.

#### Friendlier Cache and Database Download Errors

Cache-format mismatches and failed advisory database downloads now surface clearer error messages with better context. PySentry no longer leaks low-level ZIP or serde errors in places where the actionable problem is stale cache data or a provider download failure.

#### Stricter Internal Safety Checks

The codebase now enforces clippy lints for production `unwrap`, `expect`, and indexing usage. Existing intentional exceptions are documented with invariants. This does not change CLI behavior, but it reduces the chance that malformed project data or provider data can crash the binary.

### 🐛 Bug Fixes

#### OSV `affected.versions` Advisories Were Missed

Some OSV advisories enumerate affected releases in `affected.versions` instead of, or in addition to, range events. PySentry previously ignored that field, so single-source OSV scans could miss advisories whose affected versions were listed explicitly.

PySentry now converts every explicit OSV affected version into an exact inclusive range, so those advisories match correctly.

:::warning
If you run PySentry with `--sources osv`, affected findings may have been missing from previous reports. Re-run your audit on this release.
:::

#### PyPI Advisories Without Usable Fix Ranges Were Missed

The PyPI JSON API returns vulnerabilities for the specific package version being queried. When PyPI returned an advisory with no usable `fixed_in` value, PySentry emitted no affected range, and the matcher treated the advisory as not affecting the installed version.

PySentry now trusts PyPI's per-version response and emits a match-all range for these advisories, preventing them from being silently dropped.

#### PyPI Multi-Branch Fixes Dropped Later Affected Branches

PyPI advisories can list multiple fixed versions for different release branches. PySentry previously used only the first fixed version, which could miss vulnerabilities in a later branch, such as a package fixed in both `2.31.1` and `3.0.2` while `3.0.1` remained vulnerable.

PySentry now emits one affected range per fixed version, preserving multi-branch fix semantics.

#### PEP 503 Package Name Normalization

Package names are now normalized using the full PEP 503 rule: lowercase and collapse every run of `-`, `_`, and `.` to a single `-`. This fixes dotted-name mismatches such as `zope.interface`, `Zope_Interface`, and `zope-interface` referring to the same package.

The PyPA advisory cache key was bumped to `pypa-v3` because cached package indexes serialized with the old normalization could miss dotted packages.

#### Provider Cache Keys Versioned for v0.4.7 Conversions

The OSV and PyPI provider caches now use versioned keys for the v0.4.7 conversion changes. Old cache files deserialize successfully but lack the new exact, wildcard, and multi-branch ranges, so reusing them would preserve the false negatives fixed in this release.

PySentry now writes fresh provider cache entries under new prefixes and ignores the old unversioned entries.

#### Resolution Cache Key Versioning

Dependency resolution cache files now include a format version in their filename. This prevents future serialized payload changes from colliding with older binaries or older cache entries.

---

**Full Changelog**: https://github.com/nyudenkov/pysentry/compare/v0.4.6...v0.4.7

---

## v0.4.6

### ✨ New Features

#### Audit a Single Dependency Group (`--group`)

The new `--group` flag scopes an audit to specific dependency groups instead of the whole dependency tree. It is supported for uv (`uv.lock`), Poetry (`poetry.lock`), and PEP 751 (`pylock.toml`) projects. PySentry audits your main dependencies (`[project].dependencies` / `[tool.poetry.dependencies]`) plus the selected group(s) and their transitive closure, leaving the rest out:

```bash
# Audit main dependencies + the "dev" group only
pysentry-rs --group dev

# Multiple groups (repeatable or comma-separated)
pysentry-rs --group dev --group docs
pysentry-rs --group dev,docs
```

Group names are read from any of the standard locations:

- PEP 735 `[dependency-groups]` (with `include-group` recursion)
- PEP 621 `[project.optional-dependencies]`
- Poetry `[tool.poetry.group.*]`

Names are matched using PEP 735 normalization, so `--group typing-test` matches a declared `typing_test`. An unknown name fails with the list of available groups.

**`--group` requires a lock file.** Group filtering relies on a group-aware lock file — `uv.lock`, `poetry.lock`, or `pylock.toml` (including named `pylock.<name>.toml` variants) — alongside your `pyproject.toml`. On a project without one, PySentry fails fast with a clear error instead of silently auditing the full dependency set. (`Pipfile.lock` is not supported — Pipfile has no dependency-group concept.)

`--group` cannot be combined with `--exclude-extra` (or config `scope = "main"`), `--requirements-files`, or `--no-resolver`. It can also be set in config:

```toml
# .pysentry.toml
[defaults]
groups = ["dev", "docs"]
```

Resolves [#151](https://github.com/nyudenkov/pysentry/issues/151).

### 🐛 Bug Fixes

#### `fail_on` Silently Hid Vulnerabilities Below Its Threshold

`fail_on` (CLI `--fail-on`, config `defaults.fail_on`) is meant to control **only the exit code** — the severity at which an audit is considered a failure. A regression in v0.4.5 instead wired it into the matcher as a minimum-severity filter, so any vulnerability below the `fail_on` level was dropped from the report entirely rather than just being excluded from the pass/fail decision.

The effect scaled with the threshold. With the default `fail_on = "medium"`, low-severity findings disappeared from the report. With `fail_on = "critical"`, a project could contain many real high- and medium-severity vulnerabilities and still print `✓ No vulnerabilities found!` with a clean exit. On one real `uv.lock` project (90 packages), v0.4.5 reported **0** vulnerabilities under `fail_on = "critical"` while the project actually had **31**, several of them high severity.

PySentry now reports every matched vulnerability regardless of `fail_on`, and uses `fail_on` strictly to decide the exit code.

:::warning
If you run PySentry with `fail_on` set above `low` (via `--fail-on` or config), affected vulnerabilities were missing from your reports while the audit may have exited successfully. Re-run your audit on this release.
:::

Regression introduced in v0.4.5; the original decoupling shipped in v0.4.3.

#### Shared PyPA Cache Crashed Older PySentry Versions

v0.4.5 changed the on-disk format of the cached PyPA advisory database from a raw ZIP archive to JSON, but kept writing it to the same cache file. When an older PySentry (`<= 0.4.4`) then read that file, it tried to parse the JSON as a ZIP and crashed with `Cache operation failed: invalid Zip archive: Could not find EOCD`. This bit anyone running multiple PySentry versions against the same cache — for example a project that pins an older `pysentry-rs` in a dependency group while a newer one is installed elsewhere.

The PyPA database now uses a version-tagged cache file, so different formats never collide. New and old versions keep separate cache files and stop corrupting each other's reads. Already-released versions cannot be retro-fixed; if you are still on `<= 0.4.4` and hit this, run once with `--no-cache` or clear `pysentry/vulnerability-db` from your cache directory.

#### `scope = "main"` / `--exclude-extra` Ignored Dependency Groups (uv.lock)

On a `uv.lock` project, `--exclude-extra` (or config `scope = "main"`) did not exclude PEP 735 `[dependency-groups]` such as `dev` — every group member was still scanned, so a vulnerability in a dev-only tool like `pytest` was reported even though you asked for main dependencies only. uv records group members in `uv.lock` without marking *why* they were pulled in, and PySentry did not yet read those group tables.

PySentry now recognizes uv's group encoding and treats `[dependency-groups]` members as optional, so `--exclude-extra` and `scope = "main"` correctly narrow the audit to your main dependencies and their transitive closure.

Resolves [#158](https://github.com/nyudenkov/pysentry/issues/158).

#### Shared Transitive Dependencies Skipped Under `--exclude-extra` (uv.lock)

When auditing a `uv.lock` project with `--exclude-extra` (or config `scope = "main"`), a transitive dependency shared between your main dependencies and an optional dependency (a `[project.optional-dependencies]` extra) — for example a package like `certifi` reached by both — could be misclassified as optional and excluded from the scan.

:::warning
Because an excluded package is never checked, any vulnerabilities in it were silently missed while the audit still reported clean. If you rely on `--exclude-extra` or `scope = "main"` with a `uv.lock` project, re-run your audit on this release.
:::

PySentry now computes the set of packages reachable from `[project].dependencies` and subtracts it from the optional set, so a shared transitive stays in scope as long as a main dependency reaches it. Packages reachable *only* through an extra are still excluded, exactly as before.

This affects `uv.lock` projects with a companion `pyproject.toml`; other lock formats already relied on their native optional markers.

---

**Full Changelog**: https://github.com/nyudenkov/pysentry/compare/v0.4.5...v0.4.6

---

## v0.4.5

### ✨ New Features

#### `--direct-only` Now Works for All Lock File Formats

`--direct-only` now correctly identifies direct dependencies when used with any lock file format — `uv.lock`, `Pipfile.lock`, `poetry.lock`, and `pylock.toml`.

PySentry reads the companion manifest alongside the lock file (pyproject.toml, Pipfile) to determine which packages are declared as direct dependencies. When no companion manifest is found, it falls back to lock-graph inference.

```bash
pysentry-rs --direct-only
```

### ⚠️ Breaking Changes

#### `--severity` Flag Removed

The `--severity` display filter, deprecated since v0.4.3, has been removed. Use `--fail-on` to control exit behavior based on severity level.

#### `severity` Config Field Removed

The `severity` field in `[defaults]` (`.pysentry.toml` / `[tool.pysentry]` in `pyproject.toml`) has been removed alongside the CLI flag. Remove it from your config if present.

#### `--all` / `--all-extras` Flags Removed

The hidden `--all` and `--all-extras` flags have been removed. Extra dependencies are included by default; use `--exclude-extra` to opt out.

---

**Full Changelog**: https://github.com/nyudenkov/pysentry/compare/v0.4.4...v0.4.5

---

## v0.4.4

### ✨ New Features

#### Audit Without a Resolver (`--no-resolver`)

The new `--no-resolver` flag lets you audit `requirements.txt` files that are already fully pinned without invoking an external resolver (uv or pip-compile):

```bash
pysentry-rs --no-resolver
pysentry-rs --no-resolver --requirements-files requirements.txt requirements-prod.txt
```

Only `package==version` lines are processed. Unpinned entries (`requests>=2.0`), URL dependencies, and editable installs are skipped and reported. Include directives (`-r other.txt`) are also skipped with a warning — pass those files explicitly via `--requirements-files`.

`--no-resolver` automatically implies `--direct-only`. It can also be set in config:

```toml
# .pysentry.toml
[resolver]
no_resolver = true
```

Resolves [#150](https://github.com/nyudenkov/pysentry/issues/150).

### 🐛 Bug Fixes

#### Cross-Package Vulnerability Contamination

Advisories covering multiple packages (e.g. a CVE affecting both `package-a` and `package-b`) could incorrectly report a vulnerability against the wrong package. Version ranges from all affected packages in a shared advisory were merged and attributed to whichever package triggered the lookup. PySentry now filters advisory entries to the queried package before converting them, and merges vulnerabilities per-package rather than globally.

Resolves [#148](https://github.com/nyudenkov/pysentry/issues/148).

---

**Full Changelog**: https://github.com/nyudenkov/pysentry/compare/v0.4.3...v0.4.4

---

## v0.4.3

### ✨ New Features

#### Color Control (`--color`)

PySentry now has a `--color` global flag for explicit control over ANSI color output:

```bash
pysentry-rs --color auto    # Default: auto-detect from terminal and environment
pysentry-rs --color always  # Force colors even when piping to a file or CI log
pysentry-rs --color never   # Disable colors entirely
```

`auto` (default) follows terminal standards: it respects `NO_COLOR` (any value disables colors), `FORCE_COLOR`, `CI`, `TERM=dumb`, and whether stdout is a TTY. Windows ANSI color output is now also enabled automatically.

#### Table Display Mode (`--display`)

Compact output can now render structured tables, making it easier to scan vulnerability data at a glance:

```bash
pysentry-rs --compact                 # Table layout (default)
pysentry-rs --compact --display table # Explicit table layout
pysentry-rs --compact --display text  # Traditional indented text layout
```

Tables adapt to terminal width automatically. The display mode can be set in config:

```toml
# .pysentry.toml
[defaults]
display = "table"  # or "text"
```

### 🔧 Improvements

#### Direct/Transitive Tags in All Output

Every vulnerability entry now includes a `[direct]` or `[transitive]` tag in human-readable and markdown output, making it immediately clear whether the affected package is a direct dependency or pulled in transitively.

#### CVSS Version Tag in Detailed Mode

Detailed human and markdown output now shows the CVSS version alongside the score (e.g., `7.5 (v3)`), so you know which scoring standard applies.

#### Consolidated Markdown Fix Suggestions

Markdown reports now consolidate fix suggestions into package-level tables — one row per CVE — instead of repeating package information for each finding.

#### SARIF Output Enrichment

SARIF output now includes:
- SHA-256 `partialFingerprints` for stable result identity across scans
- `originalUriBaseIds` with `%SRCROOT%` for portable path resolution in GitHub Code Scanning
- CVE alias tags in rule metadata
- Actual CVSS score in `security-severity` extension property
- `precision: very-high` on all rules

#### Deterministic Fix Suggestion Ordering

Fix suggestions in all output formats are now ordered deterministically, giving consistent output across runs.

#### Default Changes

- `show_progress` is now **`false`** by default — download progress bars no longer appear unless explicitly enabled.
- `maintenance.forbid_quarantined` is now **`true`** by default — quarantined packages (confirmed malware or compromised distributions) now fail audits by default.

### 🐛 Bug Fixes

#### `output.quiet` Config Not Applied

`[output] quiet = true` in `.pysentry.toml` or `pyproject.toml` was silently ignored. The config file setting now works correctly.

Resolves [#146](https://github.com/nyudenkov/pysentry/issues/146).

#### `--severity` Decoupled from `--fail-on`

Previously, setting `--severity high` could hide medium vulnerabilities that `--fail-on medium` needed to evaluate, causing a silent mismatch: the audit would display as clean while still exiting with a failure code (or vice versa).

`--severity` is now a **display-only post-hoc filter**. `--fail-on` always evaluates the full set of vulnerabilities regardless of `--severity`. `--severity` will be removed in v0.5 — use `--fail-on` for exit-code control.

#### SARIF File URIs on Windows

Windows paths produced invalid `file://C:\Users\...` URIs in SARIF output. PySentry now generates RFC 8089-compliant `file:///C:/Users/...` URIs, enabling correct path resolution in GitHub Code Scanning on Windows runners.

:::warning Breaking Change

**JSON `severity` values are now lowercase.** The `severity` field in JSON output serializes as `"medium"` instead of `"MEDIUM"`. Update any JSON consumers (scripts, dashboards, integrations) that check or compare severity strings.

:::

---

**Full Changelog**: https://github.com/nyudenkov/pysentry/compare/v0.4.2...v0.4.3

---
