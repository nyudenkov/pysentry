---
sidebar_position: 3
---

# Command Line Options

Complete reference for all PySentry command line options.

## General Options

| Option | Description | Default |
|--------|-------------|---------|
| `[PATH]` | Path to project directory | Current directory |
| `--format` | Output format: `human`, `json`, `sarif`, `markdown` | `human` |
| `-o`, `--output` | Output file path | stdout |
| `-v`, `--verbose` | Increase verbosity: `-v` (warn), `-vv` (info), `-vvv` (debug), `-vvvv` (trace) | error level |
| `-q`, `--quiet` | Suppress all output | `false` |
| `--color` | Color output: `auto`, `always`, `never`. `auto` respects `NO_COLOR`, `FORCE_COLOR`, CI, and terminal detection | `auto` |
| `--config` | Custom configuration file path | Auto-discovered |
| `--no-config` | Disable configuration file loading | `false` |
| `--include-withdrawn` | Include withdrawn vulnerabilities | `false` |
| `--help` | Display help information | - |
| `--version` | Display version information | - |

## Filtering Options

| Option | Description | Default |
|--------|-------------|---------|
| `--fail-on` | Fail (exit non-zero) on vulnerabilities >= severity | `medium` |
| `--sources` | Vulnerability sources: `pypa`, `pypi`, `osv` (multiple) | `pypa,pypi,osv` |
| `--service-url` | Override the OSV API base URL (custom/self-hosted OSV-compatible endpoint). Only valid with `--sources osv` | public OSV API |
| `--exclude-extra` | Exclude extra dependencies (dev, optional, etc) | `false` |
| `--group` | Audit only the named dependency group(s) plus main dependencies (repeatable, comma-separated). Requires a lock file. Conflicts with `--exclude-extra` | `[]` |
| `--include-scripts` | Also scan PEP 723 Python scripts found under the project directory | `false` |
| `--direct-only` | Check only direct dependencies | `false` |
| `--detailed` | Show full vulnerability descriptions (summary + full text) | `false` |
| `--compact` | Compact output: summary line + one-liner per vulnerability, no descriptions or fix suggestions (this is the default) | `false` |
| `--display` | Output display style: `text` or `table`. Applies to compact mode only | `table` |
| `--no-fail-on-unknown` | Don't fail on vulnerabilities with unknown severity | `false` |
| `--no-fail-on-partial` | Continue on the sources that succeeded instead of failing when a vulnerability source cannot be fetched | `false` |

::: note
Human output is **compact by default** (since v0.5.0) and shows each finding's severity level. Pass `--detailed` for full descriptions, numeric CVSS scores, and references. `--compact` and `--detailed` are mutually exclusive — using both together causes an error.
:::

::: note
By default a partial scan (one source fetched, another failed) exits `2` because results are incomplete — the findings and a partial-scan marker are still printed first. `--no-fail-on-partial` continues on the sources that succeeded. If **every** source fails, the run is always a hard error.
:::

### Dependency Group Filtering (`--group`)

`--group` scopes the audit to specific dependency groups instead of the entire dependency tree. It is supported for uv (`uv.lock`), Poetry (`poetry.lock`), and PEP 751 (`pylock.toml`) projects. The audit covers your main dependencies (`[project].dependencies` / `[tool.poetry.dependencies]`) plus the selected group(s) and their transitive closure.

In a uv workspace, main dependencies and groups are those of every member package. The group name itself has to be declared in the root `pyproject.toml`.

```bash
pysentry-rs --group dev                 # main + the "dev" group
pysentry-rs --group dev --group docs    # multiple groups (repeatable)
pysentry-rs --group dev,docs            # or comma-separated
```

Group names are resolved from any of:

- PEP 735 `[dependency-groups]` (with `include-group` recursion)
- PEP 621 `[project.optional-dependencies]`
- Poetry `[tool.poetry.group.*]`

Names match by PEP 735 normalization (`--group typing-test` matches a declared `typing_test`). An unknown name fails with the list of available groups.

:::warning Requires a lock file
`--group` needs a group-aware lock file — `uv.lock`, `poetry.lock`, or `pylock.toml` (including named `pylock.<name>.toml` variants) — next to your `pyproject.toml`. Without one, PySentry exits with an error rather than silently auditing every dependency. `Pipfile.lock` is **not** supported (Pipfile has no dependency-group concept).

A `pylock.toml` works with `--group` only when it records dependencies between packages (`packages.dependencies`, which PEP 751 makes optional). Locks exported by uv and pip leave it out, and PySentry exits with an error for them. Scan `uv.lock` instead, or export a `pylock.toml` limited to the packages you want audited and scan it without `--group`.
:::

`--group` cannot be combined with `--exclude-extra` (or config `scope = "main"`), `--requirements-files`, or `--no-resolver`. It can also be set in config via `[defaults] groups` — see [Configuration Files](./config-files.md).


## Ignore Options

| Option | Description | Default |
|--------|-------------|---------|
| `--ignore` | Vulnerability IDs to ignore: still reported (tagged as suppressed), excluded from the exit code (repeatable) | `[]` |
| `--ignore-while-no-fix` | Vulnerability IDs to ignore only while no fix is available: still reported (tagged as suppressed), excluded from the exit code (repeatable) | `[]` |

## Cache Options

| Option | Description | Default |
|--------|-------------|---------|
| `--no-cache` | Disable all caching | `false` |
| `--cache-dir` | Custom cache directory | Platform-specific |
| `--resolution-cache-ttl` | Resolution cache TTL in hours | `24` |
| `--no-resolution-cache` | Disable resolution caching only | `false` |
| `--clear-resolution-cache` | Clear resolution cache on startup | `false` |

## Resolver Options

| Option | Description | Default |
|--------|-------------|---------|
| `--resolver` | Dependency resolver: `uv`, `pip-tools` | `uv` |
| `--requirements-files` | Specific requirements files to audit (disables auto-discovery, repeatable) | `[]` |
| `--no-resolver` | Skip dependency resolution; audit only pinned (`package==version`) packages directly. Unpinned entries are skipped. Implies `--direct-only` | `false` |

## Maintenance Options

| Option | Description | Default |
|--------|-------------|---------|
| `--no-maintenance-check` | Disable PEP 792 project status checks | `false` |
| `--forbid-archived` | Fail on archived packages | `false` |
| `--forbid-deprecated` | Fail on deprecated packages | `false` |
| `--forbid-quarantined` | Fail on quarantined packages (malware/compromised) | `true` |
| `--forbid-unmaintained` | Fail on any unmaintained packages | `false` |
| `--maintenance-direct-only` | Only check direct dependencies for maintenance status | `false` |
| `--maintenance-cache-ttl` | Maintenance status cache TTL in hours | `1` |

## CI Options

| Option | Description | Default |
|--------|-------------|---------|
| `--no-ci-detect` | Disable automatic CI environment detection | `false` |

## Subcommands

### Config Subcommand

```bash
pysentry-rs config <COMMAND>
```

| Command | Description |
|---------|-------------|
| `init` | Generate a configuration file |
| `show` | Display current configuration |
| `validate` | Validate configuration file |
| `path` | Show configuration file path |

#### Config Init Options

```bash
pysentry-rs config init [OPTIONS]
```

| Option | Description |
|--------|-------------|
| `-o`, `--output` | Output file path (default: stdout) |
| `--force` | Overwrite existing configuration file |
| `--minimal` | Generate minimal configuration with only essential options |

### Resolvers Subcommand

Check available dependency resolvers:

```bash
pysentry-rs resolvers
```

Shows which resolvers (`uv`, `pip-tools`) are installed and available for requirements resolution.

### Check-Version Subcommand

Check for newer PySentry versions:

```bash
pysentry-rs check-version
```

Compares installed version with the latest available release.

## Usage Examples

:::note
Examples use `pysentry-rs`. If you installed via `cargo install pysentry` or a binary release, replace it with `pysentry` throughout.
:::

### Basic Scanning

```bash
# Scan current directory
pysentry-rs

# Scan specific project
pysentry-rs /path/to/project

# Scan with JSON output
pysentry-rs --format json --output results.json
```

### Filtering

```bash
# Only fail on critical vulnerabilities
pysentry-rs --fail-on critical

# Use specific vulnerability sources
pysentry-rs --sources pypa --sources osv

# Use a self-hosted OSV-compatible mirror (air-gapped / corporate CI)
pysentry-rs --sources osv --service-url https://osv.internal.example.com

# Audit only the "dev" group plus main deps (requires a lock file)
pysentry-rs --group dev
```

### Ignoring Vulnerabilities

```bash
# Ignore specific vulnerabilities
pysentry-rs --ignore CVE-2023-12345 --ignore GHSA-xxxx-yyyy-zzzz

# Ignore vulnerabilities without fixes
pysentry-rs --ignore-while-no-fix CVE-2025-8869
```

### Cache Control

```bash
# Disable all caching
pysentry-rs --no-cache

# Clear resolution cache before scanning
pysentry-rs --clear-resolution-cache

# Use custom cache directory
pysentry-rs --cache-dir /tmp/pysentry-cache
```

### PEP 723 Scripts

```bash
# Audit a Python script with inline PEP 723 metadata
pysentry-rs script.py

# Include PEP 723 scripts when scanning a project directory
pysentry-rs --include-scripts .

# Audit only pinned script dependencies without invoking a resolver
pysentry-rs --no-resolver script.py
```

When `--include-scripts` is used with a directory, PySentry keeps the normal project parser (`uv.lock`, `pyproject.toml`, `requirements.txt`, etc.) and adds dependencies from PEP 723 scripts found under that directory. Human output marks script-origin findings with the script path, for example `direct @ tools/audit.py`.

### Requirements.txt

```bash
# Specify requirements files explicitly (disables auto-discovery)
pysentry-rs --requirements-files requirements-dev.txt requirements-test.txt

# Force specific resolver
pysentry-rs --resolver uv

# Audit pinned requirements without invoking an external resolver
pysentry-rs --no-resolver
pysentry-rs --no-resolver --requirements-files requirements.txt requirements-prod.txt
```

### Output Detail

```bash
# Default output: summary + one-liner per vulnerability + fix suggestions
pysentry-rs

# Compact output with table layout (default)
pysentry-rs --compact

# Compact output with traditional text layout
pysentry-rs --compact --display text

# Detailed output: full vulnerability descriptions included
pysentry-rs --detailed
```

### Color Control

```bash
# Auto-detect colors from terminal (default)
pysentry-rs --color auto

# Force colors even when piping to a file or CI
pysentry-rs --color always

# Disable colors entirely (same effect as NO_COLOR=1)
pysentry-rs --color never
```

### Maintenance Checks

```bash
# Fail on quarantined packages only
pysentry-rs --forbid-quarantined

# Fail on any unmaintained package
pysentry-rs --forbid-unmaintained

# Check only direct dependencies
pysentry-rs --forbid-unmaintained --maintenance-direct-only

# Cache maintenance status responses for 6 hours
pysentry-rs --maintenance-cache-ttl 6
```

### CI/CD

```bash
# PySentry auto-detects GitHub Actions and emits native annotations
# No extra flags needed — just run pysentry-rs

# Disable CI detection (run as if locally)
pysentry-rs --no-ci-detect

# Don't fail on unknown severity vulnerabilities
pysentry-rs --no-fail-on-unknown
```

### Debugging

```bash
# Verbose output (warnings)
pysentry-rs -v

# More verbose (info level)
pysentry-rs -vv

# Debug output
pysentry-rs -vvv

# Maximum verbosity (trace)
pysentry-rs -vvvv
```
