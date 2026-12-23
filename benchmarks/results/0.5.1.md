# PySentry vs pip-audit Benchmark Report

**Generated:** 2026-12-23 01:16:07  
**Duration:** 41m 29.56s  
**Tools:** pip-audit 2.10.1, pysentry 0.5.1  
**Runs per config:** 5 (reported value is the **median**; ± is stdev)

## Methodology

Each configuration is run multiple times; the table shows the median execution time with min and stdev, median peak memory (summed over the process tree — both tools shell out to a resolver), and the vulnerability count each tool reported.

**Read speed alongside the vuln count.** The tools query different advisory databases, so a faster tool that reports fewer vulnerabilities is not strictly faster at the same work.

The vuln columns are **Distinct** (unique flaws after collapsing GHSA/PYSEC/CVE aliases — the real coverage, comparable across tools) and **Reported** (what the tool actually printed). A ⚠️ marks a Reported count higher than Distinct: the tool lists the same flaw under several advisory IDs. pysentry collapses them; pip-audit's OSV service does not, so it over-reports.

Every dataset is measured **cold** and **hot**. Cold clears all caches first — it is the fresh-CI-run experience (includes the vulnerability DB download and is network-sensitive). Hot has a warm DB and reflects steady-state throughput.

Most pysentry configs run with PEP 792 maintenance checks **off** (pip-audit has no equivalent, so this keeps the core comparison vuln-vs-vuln). The `pysentry-pypi-maintenance` config leaves them **on** so the feature's cost is visible.

### Datasets

| Dataset | Packages | Mode |
|---------|----------|------|
| small_requirements | 10 | resolve |
| large_requirements | 55 | resolve |
| pinned_requirements | 185 | audit-only (pinned, reproducible) |
| pinned_large_requirements | 692 | audit-only (pinned, reproducible) |

- **resolve** — unpinned specs, dependency resolution ON. Includes resolver cost; pysentry uses `uv`, pip-audit uses `pip`. Not pinned, so results drift as the ecosystem and advisory DB change over time.
- **audit-only** — pinned input, resolution OFF on both tools (`--no-resolver` / `--no-deps --disable-pip`). This isolates audit throughput from resolver choice and is reproducible.

### Commands

| Config | Command |
|--------|---------|
| pysentry-pypa | `pysentry --format json --resolver uv --sources pypa --no-maintenance-check <path>` |
| pysentry-osv | `pysentry --format json --resolver uv --sources osv --no-maintenance-check <path>` |
| pysentry-pypi | `pysentry --format json --resolver uv --sources pypi --no-maintenance-check <path>` |
| pysentry-all-sources | `pysentry --format json --resolver uv --sources pypa,osv,pypi --no-maintenance-check <path>` |
| pysentry-pypi-maintenance | `pysentry --format json --resolver uv --sources pypi <path>` |
| pip-audit-pypi | `pip-audit --format json -s pypi --requirement <path>` |
| pip-audit-osv | `pip-audit --format json -s osv --requirement <path>` |

## Test Environment

- **Platform:** Linux-7.0.0-1021-aws-x86_64-with-glibc2.43
- **Python:** 3.11.18
- **CPU Cores:** 4
- **Total Memory:** 15.33 GB

## Performance

### small_requirements — cold cache

| Config | Median Time | Min | Stdev | Rel | Peak Mem | Distinct | Reported |
|--------|-------------|-----|-------|-----|----------|----------|----------|
| 🥇 pysentry-pypi | 0.395s | 0.363s | ±0.020s | 1.00x | 62.87 MB | 0 | 0 |
| 🥈 pysentry-pypi-maintenance | 0.455s | 0.411s | ±0.094s | 1.15x | 59.62 MB | 0 | 0 |
| pysentry-osv | 0.604s | 0.473s | ±0.305s | 1.53x | 62.21 MB | 0 | 0 |
| pysentry-all-sources | 1.759s | 1.732s | ±0.023s | 4.46x | 293.36 MB | 0 | 0 |
| pysentry-pypa | 1.808s | 1.741s | ±0.138s | 4.58x | 292.10 MB | 0 | 0 |
| pip-audit-pypi | 5.862s | 5.759s | ±0.104s | 14.86x | 142.38 MB | 0 | 0 |
| pip-audit-osv | 8.545s | 8.304s | ±0.263s | 21.66x | 142.37 MB | 0 | 0 |

### small_requirements — hot cache

| Config | Median Time | Min | Stdev | Rel | Peak Mem | Distinct | Reported |
|--------|-------------|-----|-------|-----|----------|----------|----------|
| 🥇 pysentry-osv | 0.217s | 0.211s | ±0.007s | 1.00x | 60.82 MB | 0 | 0 |
| 🥈 pysentry-pypi | 0.250s | 0.218s | ±0.020s | 1.15x | 60.77 MB | 0 | 0 |
| pysentry-pypi-maintenance | 0.253s | 0.240s | ±0.043s | 1.17x | 62.17 MB | 0 | 0 |
| pysentry-pypa | 0.822s | 0.805s | ±0.027s | 3.79x | 394.12 MB | 0 | 0 |
| pysentry-all-sources | 0.836s | 0.814s | ±0.021s | 3.86x | 394.49 MB | 0 | 0 |
| pip-audit-pypi | 4.871s | 4.844s | ±0.037s | 22.45x | 142.45 MB | 0 | 0 |
| pip-audit-osv | 7.715s | 7.595s | ±2.208s | 35.56x | 142.54 MB | 0 | 0 |

### large_requirements — cold cache

| Config | Median Time | Min | Stdev | Rel | Peak Mem | Distinct | Reported |
|--------|-------------|-----|-------|-----|----------|----------|----------|
| 🥇 pysentry-pypi | 0.795s | 0.763s | ±0.080s | 1.00x | 154.15 MB | 1 | 1 |
| 🥈 pysentry-pypi-maintenance | 0.895s | 0.871s | ±0.023s | 1.13x | 161.31 MB | 1 | 1 |
| pysentry-osv | 1.086s | 0.974s | ±0.060s | 1.37x | 158.92 MB | 1 | 1 |
| pysentry-pypa | 2.114s | 2.044s | ±0.073s | 2.66x | 292.10 MB | 0 | 0 |
| pysentry-all-sources | 2.166s | 2.100s | ±0.054s | 2.72x | 294.37 MB | 1 | 1 |
| pip-audit-pypi | 12.646s | 12.572s | ±0.133s | 15.90x | 216.94 MB | 1 | 1 |
| pip-audit-osv | 28.062s | 27.448s | ±1.549s | 35.29x | 216.90 MB | 1 | 1 |

### large_requirements — hot cache

| Config | Median Time | Min | Stdev | Rel | Peak Mem | Distinct | Reported |
|--------|-------------|-----|-------|-----|----------|----------|----------|
| 🥇 pysentry-pypi | 0.565s | 0.553s | ±0.038s | 1.00x | 156.54 MB | 1 | 1 |
| 🥈 pysentry-osv | 0.590s | 0.568s | ±0.028s | 1.04x | 153.34 MB | 1 | 1 |
| pysentry-pypi-maintenance | 0.622s | 0.581s | ±0.022s | 1.10x | 158.24 MB | 1 | 1 |
| pysentry-pypa | 1.156s | 1.105s | ±0.048s | 2.05x | 394.33 MB | 0 | 0 |
| pysentry-all-sources | 1.197s | 1.142s | ±0.037s | 2.12x | 394.35 MB | 1 | 1 |
| pip-audit-pypi | 8.806s | 8.509s | ±0.158s | 15.57x | 215.43 MB | 1 | 1 |
| pip-audit-osv | 24.671s | 24.451s | ±0.536s | 43.63x | 215.47 MB | 1 | 1 |

### pinned_requirements — cold cache

| Config | Median Time | Min | Stdev | Rel | Peak Mem | Distinct | Reported |
|--------|-------------|-----|-------|-----|----------|----------|----------|
| 🥇 pysentry-pypi | 0.310s | 0.262s | ±0.217s | 1.00x | 21.36 MB | 232 | 232 |
| 🥈 pysentry-pypi-maintenance | 0.369s | 0.346s | ±0.123s | 1.19x | 49.64 MB | 232 | 232 |
| pysentry-pypa | 1.525s | 1.494s | ±0.050s | 4.92x | 292.57 MB | 142 | 142 |
| pip-audit-pypi | 2.853s | 2.713s | ±0.413s | 9.21x | 55.63 MB | 232 | 332 ⚠️ |
| pysentry-all-sources | 5.100s | 4.955s | ±1.042s | 16.46x | 315.34 MB | 235 | 235 |
| pysentry-osv | 5.220s | 4.198s | ±1.231s | 16.85x | 34.34 MB | 234 | 234 |
| pip-audit-osv | 29.243s | 26.674s | ±1.328s | 94.38x | 54.38 MB | 234 | 372 ⚠️ |

### pinned_requirements — hot cache

| Config | Median Time | Min | Stdev | Rel | Peak Mem | Distinct | Reported |
|--------|-------------|-----|-------|-----|----------|----------|----------|
| 🥇 pysentry-pypi | 0.021s | 0.020s | ±0.001s | 1.00x | 7.91 MB | 232 | 232 |
| 🥈 pysentry-pypi-maintenance | 0.024s | 0.024s | ±0.001s | 1.19x | 7.94 MB | 232 | 232 |
| pysentry-osv | 0.069s | 0.069s | ±0.001s | 3.37x | 42.25 MB | 234 | 234 |
| pip-audit-pypi | 0.538s | 0.534s | ±0.002s | 26.10x | 54.54 MB | 232 | 332 ⚠️ |
| pysentry-pypa | 0.617s | 0.609s | ±0.006s | 29.94x | 394.47 MB | 142 | 142 |
| pysentry-all-sources | 0.676s | 0.673s | ±0.003s | 32.81x | 419.89 MB | 235 | 235 |
| pip-audit-osv | 32.395s | 29.310s | ±2.003s | 1572.20x | 54.45 MB | 234 | 372 ⚠️ |

### pinned_large_requirements — cold cache

| Config | Median Time | Min | Stdev | Rel | Peak Mem | Distinct | Reported |
|--------|-------------|-----|-------|-----|----------|----------|----------|
| 🥇 pysentry-pypi | 0.685s | 0.644s | ±1.002s | 1.00x | 21.56 MB | 218 | 218 |
| 🥈 pysentry-pypi-maintenance | 0.925s | 0.835s | ±0.430s | 1.35x | 53.76 MB | 218 | 218 |
| pysentry-pypa | 1.537s | 1.506s | ±0.227s | 2.24x | 293.26 MB | 134 | 134 |
| pysentry-osv | 4.982s | 4.096s | ±1.511s | 7.27x | 41.48 MB | 226 | 226 |
| pysentry-all-sources | 5.453s | 4.844s | ±2.998s | 7.96x | 321.23 MB | 226 | 226 |
| pip-audit-pypi | 9.268s | 8.917s | ±7.150s | 13.53x | 54.82 MB | 218 | 253 ⚠️ |
| pip-audit-osv | 1m 48.44s | 1m 41.90s | ±4.037s | 158.36x | 54.98 MB | 226 | 353 ⚠️ |

### pinned_large_requirements — hot cache

| Config | Median Time | Min | Stdev | Rel | Peak Mem | Distinct | Reported |
|--------|-------------|-----|-------|-----|----------|----------|----------|
| 🥇 pysentry-pypi | 0.021s | 0.021s | ±0.001s | 1.00x | 7.89 MB | 218 | 218 |
| 🥈 pysentry-pypi-maintenance | 0.029s | 0.028s | ±0.001s | 1.33x | 7.99 MB | 218 | 218 |
| pysentry-osv | 0.113s | 0.108s | ±0.003s | 5.25x | 39.82 MB | 226 | 226 |
| pysentry-pypa | 0.635s | 0.624s | ±0.007s | 29.58x | 394.65 MB | 134 | 134 |
| pysentry-all-sources | 0.731s | 0.729s | ±0.004s | 34.03x | 430.00 MB | 226 | 226 |
| pip-audit-pypi | 0.968s | 0.968s | ±0.003s | 45.07x | 54.43 MB | 218 | 253 ⚠️ |
| pip-audit-osv | 1m 44.00s | 1m 37.84s | ±7.901s | 4841.57x | 55.11 MB | 226 | 353 ⚠️ |

## Choosing a pysentry configuration

Concrete cost of each pysentry option. `vs best` is relative to the fastest pysentry config on that row. Source choice (`pypa` / `osv` / `pypi` / `all-sources`) trades coverage against speed and memory; `pysentry-pypi-maintenance` is the only config with PEP 792 maintenance checks on, so its delta is that feature's cost.

### small_requirements — cold cache

| Config | Median Time | Peak Mem | Distinct | Reported | vs best |
|--------|-------------|----------|----------|----------|---------|
| pysentry-pypi | 0.395s | 62.87 MB | 0 | 0 | 1.00x |
| pysentry-pypi-maintenance | 0.455s | 59.62 MB | 0 | 0 | 1.15x |
| pysentry-osv | 0.604s | 62.21 MB | 0 | 0 | 1.53x |
| pysentry-all-sources | 1.759s | 293.36 MB | 0 | 0 | 4.46x |
| pysentry-pypa | 1.808s | 292.10 MB | 0 | 0 | 4.58x |

### small_requirements — hot cache

| Config | Median Time | Peak Mem | Distinct | Reported | vs best |
|--------|-------------|----------|----------|----------|---------|
| pysentry-osv | 0.217s | 60.82 MB | 0 | 0 | 1.00x |
| pysentry-pypi | 0.250s | 60.77 MB | 0 | 0 | 1.15x |
| pysentry-pypi-maintenance | 0.253s | 62.17 MB | 0 | 0 | 1.17x |
| pysentry-pypa | 0.822s | 394.12 MB | 0 | 0 | 3.79x |
| pysentry-all-sources | 0.836s | 394.49 MB | 0 | 0 | 3.86x |

### large_requirements — cold cache

| Config | Median Time | Peak Mem | Distinct | Reported | vs best |
|--------|-------------|----------|----------|----------|---------|
| pysentry-pypi | 0.795s | 154.15 MB | 1 | 1 | 1.00x |
| pysentry-pypi-maintenance | 0.895s | 161.31 MB | 1 | 1 | 1.13x |
| pysentry-osv | 1.086s | 158.92 MB | 1 | 1 | 1.37x |
| pysentry-pypa | 2.114s | 292.10 MB | 0 | 0 | 2.66x |
| pysentry-all-sources | 2.166s | 294.37 MB | 1 | 1 | 2.72x |

### large_requirements — hot cache

| Config | Median Time | Peak Mem | Distinct | Reported | vs best |
|--------|-------------|----------|----------|----------|---------|
| pysentry-pypi | 0.565s | 156.54 MB | 1 | 1 | 1.00x |
| pysentry-osv | 0.590s | 153.34 MB | 1 | 1 | 1.04x |
| pysentry-pypi-maintenance | 0.622s | 158.24 MB | 1 | 1 | 1.10x |
| pysentry-pypa | 1.156s | 394.33 MB | 0 | 0 | 2.05x |
| pysentry-all-sources | 1.197s | 394.35 MB | 1 | 1 | 2.12x |

### pinned_requirements — cold cache

| Config | Median Time | Peak Mem | Distinct | Reported | vs best |
|--------|-------------|----------|----------|----------|---------|
| pysentry-pypi | 0.310s | 21.36 MB | 232 | 232 | 1.00x |
| pysentry-pypi-maintenance | 0.369s | 49.64 MB | 232 | 232 | 1.19x |
| pysentry-pypa | 1.525s | 292.57 MB | 142 | 142 | 4.92x |
| pysentry-all-sources | 5.100s | 315.34 MB | 235 | 235 | 16.46x |
| pysentry-osv | 5.220s | 34.34 MB | 234 | 234 | 16.85x |

### pinned_requirements — hot cache

| Config | Median Time | Peak Mem | Distinct | Reported | vs best |
|--------|-------------|----------|----------|----------|---------|
| pysentry-pypi | 0.021s | 7.91 MB | 232 | 232 | 1.00x |
| pysentry-pypi-maintenance | 0.024s | 7.94 MB | 232 | 232 | 1.19x |
| pysentry-osv | 0.069s | 42.25 MB | 234 | 234 | 3.37x |
| pysentry-pypa | 0.617s | 394.47 MB | 142 | 142 | 29.94x |
| pysentry-all-sources | 0.676s | 419.89 MB | 235 | 235 | 32.81x |

### pinned_large_requirements — cold cache

| Config | Median Time | Peak Mem | Distinct | Reported | vs best |
|--------|-------------|----------|----------|----------|---------|
| pysentry-pypi | 0.685s | 21.56 MB | 218 | 218 | 1.00x |
| pysentry-pypi-maintenance | 0.925s | 53.76 MB | 218 | 218 | 1.35x |
| pysentry-pypa | 1.537s | 293.26 MB | 134 | 134 | 2.24x |
| pysentry-osv | 4.982s | 41.48 MB | 226 | 226 | 7.27x |
| pysentry-all-sources | 5.453s | 321.23 MB | 226 | 226 | 7.96x |

### pinned_large_requirements — hot cache

| Config | Median Time | Peak Mem | Distinct | Reported | vs best |
|--------|-------------|----------|----------|----------|---------|
| pysentry-pypi | 0.021s | 7.89 MB | 218 | 218 | 1.00x |
| pysentry-pypi-maintenance | 0.029s | 7.99 MB | 218 | 218 | 1.33x |
| pysentry-osv | 0.113s | 39.82 MB | 226 | 226 | 5.25x |
| pysentry-pypa | 0.635s | 394.65 MB | 134 | 134 | 29.58x |
| pysentry-all-sources | 0.731s | 430.00 MB | 226 | 226 | 34.03x |