// SPDX-License-Identifier: MIT
//
// Regression guard: on a pylock.toml without `packages.dependencies` (uv and pip export it
// that way) a permissive `[groups.*]` threshold loosened the global `fail_on` for a package
// the group names, even when a main dependency pulls the same package in. The lock cannot
// show that, so the scan exited 0 with a high finding in a production dependency.
//
// Hermetic: PyPI is the only source and its per-package cache is seeded, so nothing is
// fetched; the proxy variables point at a closed port in case something tries anyway. The
// seeded entries use the `pypi-v3` cache key: once that marker is bumped the scan goes to the
// closed port and exits 2, and the key here has to follow it. Every test also checks that the
// seeded finding is in the report.
//
// skipped: named variants (`pylock.<name>.toml`), a main dependency that reaches the scan
// only through `--include-scripts`, and a lock that records dependencies for only some of its
// packages (there the lenient threshold still applies); add when those paths change.

// Test helpers, not `#[test]` fns, so clippy's allow-expect-in-tests does not cover them.
#![allow(clippy::expect_used)]

use pysentry::AuditCache;
use tempfile::TempDir;

const WARNING: &str = "pylock.toml records no dependencies between its packages";

// `shared-lib` is named by the `dev` group; in a real project `app-core` may pull it in too.
const MAIN_AND_DEV: &str = "[project]\nname = \"myapp\"\nversion = \"0.1.0\"\n\
                            dependencies = [\"app-core>=1.0\"]\n\n\
                            [dependency-groups]\ndev = [\"shared-lib\"]\n";

// The `dev` group names a package the lock does not hold, so no group threshold applies.
const MAIN_AND_UNLOCKED_DEV: &str = "[project]\nname = \"myapp\"\nversion = \"0.1.0\"\n\
                                     dependencies = [\"app-core>=1.0\"]\n\n\
                                     [dependency-groups]\ndev = [\"not-in-lock\"]\n";

// No main dependencies: nothing ships to production, whatever the lock records.
const DEV_ONLY: &str = "[project]\nname = \"tooling\"\nversion = \"0.1.0\"\n\n\
                        [dependency-groups]\ndev = [\"shared-lib\"]\n";

// What the PyPI source caches for a package: one high-severity advisory for `shared-lib`.
const SHARED_LIB_ADVISORIES: &str = r#"[{"id":"TEST-0001","summary":"seeded advisory","description":null,"severity":"high","affected_versions":[{"min":"2.0.0","max":"2.0.0","constraint":"==2.0.0","max_inclusive":true}],"fixed_versions":[],"references":[],"cvss_score":null,"cvss_version":null,"published":null,"modified":null,"source":"pypi","withdrawn":null,"aliases":[]}]"#;

struct Audit {
    exit_code: Option<i32>,
    /// The threshold the report names for its failing findings, if any failed.
    failing_threshold: Option<String>,
    stderr: String,
}

/// Audits `app-core 1.0.0` + `shared-lib 2.0.0` with the thresholds read from a config file.
/// `package_keys` is appended to both `[[packages]]` tables of the lock.
async fn audit(
    pyproject: &str,
    package_keys: &str,
    global_fail_on: &str,
    dev_fail_on: &str,
) -> Audit {
    let project = TempDir::new().expect("project tempdir");
    std::fs::write(project.path().join("pyproject.toml"), pyproject).expect("write pyproject");
    std::fs::write(
        project.path().join("pylock.toml"),
        format!(
            "lock-version = \"1.0\"\ncreated-by = \"test\"\n\n\
             [[packages]]\nname = \"app-core\"\nversion = \"1.0.0\"\n{package_keys}\n\
             [[packages]]\nname = \"shared-lib\"\nversion = \"2.0.0\"\n{package_keys}"
        ),
    )
    .expect("write pylock.toml");
    let config = project.path().join(".pysentry.toml");
    std::fs::write(
        &config,
        format!(
            "version = 1\n\n[defaults]\nfail_on = \"{global_fail_on}\"\n\n\
             [groups.dev]\nfail_on = \"{dev_fail_on}\"\n"
        ),
    )
    .expect("write .pysentry.toml");

    let cache_dir = TempDir::new().expect("cache tempdir");
    let cache = AuditCache::new(cache_dir.path().to_path_buf());
    for (key, payload) in [
        ("pypi-v3-app-core-1.0.0", "[]"),
        ("pypi-v3-shared-lib-2.0.0", SHARED_LIB_ADVISORIES),
    ] {
        cache
            .database_entry(key)
            .write(payload.as_bytes())
            .await
            .expect("seed PyPI cache");
    }

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_pysentry"))
        .arg(project.path())
        .args([
            "--sources",
            "pypi",
            "--format",
            "json",
            "--no-maintenance-check",
            "--no-ci-detect",
        ])
        .arg("--cache-dir")
        .arg(cache_dir.path())
        .env("PYSENTRY_CONFIG", &config)
        .env_remove("PYSENTRY_NO_CONFIG")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        // A NO_PROXY from the environment would let a request past the closed port.
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .expect("run pysentry");

    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    let report: serde_json::Value = serde_json::from_slice(&output.stdout)
        .unwrap_or_else(|e| panic!("stdout is not a JSON report: {e}\nstderr: {stderr}"));
    assert_eq!(
        report
            .pointer("/vulnerabilities")
            .and_then(|findings| findings.as_array())
            .map(Vec::len),
        Some(1),
        "the seeded advisory is the one finding; stderr: {stderr}"
    );
    Audit {
        exit_code: output.status.code(),
        failing_threshold: report
            .pointer("/failing/threshold")
            .and_then(|threshold| threshold.as_str())
            .map(str::to_owned),
        stderr,
    }
}

#[tokio::test]
async fn test_lenient_group_cannot_loosen_global_on_lock_without_dependency_records() {
    let audit = audit(MAIN_AND_DEV, "", "medium", "critical").await;

    assert_eq!(
        (audit.exit_code, audit.failing_threshold.as_deref()),
        (Some(1), Some("medium")),
        "a high finding fails the medium global threshold; the lock cannot show that \
         shared-lib is dev-only\nstderr: {}",
        audit.stderr
    );
    assert!(
        audit.stderr.contains(WARNING),
        "stderr says why the group threshold did not apply:\n{}",
        audit.stderr
    );
}

// What the fix must not take away: a stricter group threshold still fails the packages the
// group names. The global threshold alone (critical) would let the high finding pass, and
// a run that ignored the config would report the default threshold (medium), not `high`.
#[tokio::test]
async fn test_strict_group_still_tightens_on_lock_without_dependency_records() {
    let audit = audit(MAIN_AND_DEV, "", "critical", "high").await;

    assert_eq!(
        (audit.exit_code, audit.failing_threshold.as_deref()),
        (Some(1), Some("high")),
        "a high finding in a dev-named package fails the high dev threshold\nstderr: {}",
        audit.stderr
    );
}

// `dependencies = []` on every package is a record: shared-lib is dev-only for certain, and
// the lenient dev threshold applies as before.
#[tokio::test]
async fn test_lenient_group_applies_on_lock_with_dependency_records() {
    let audit = audit(MAIN_AND_DEV, "dependencies = []\n", "medium", "critical").await;

    assert_eq!(
        (audit.exit_code, audit.failing_threshold.as_deref()),
        (Some(0), None),
        "a dev-only high finding passes the critical dev threshold\nstderr: {}",
        audit.stderr
    );
    assert!(
        !audit.stderr.contains(WARNING),
        "a lock that records dependencies gets no warning:\n{}",
        audit.stderr
    );
}

// Without main dependencies no package can ship to production through them, so the lenient
// dev threshold applies even though the lock records nothing.
#[tokio::test]
async fn test_lenient_group_applies_when_project_has_no_main_dependencies() {
    let audit = audit(DEV_ONLY, "", "medium", "critical").await;

    assert_eq!(
        (audit.exit_code, audit.failing_threshold.as_deref()),
        (Some(0), None),
        "a high finding in a dev-only project passes the critical dev threshold\nstderr: {}",
        audit.stderr
    );
    assert!(
        !audit.stderr.contains(WARNING),
        "nothing is floored, so there is nothing to warn about:\n{}",
        audit.stderr
    );
}

// The global threshold decides here with or without the fix, so the warning would be noise.
#[tokio::test]
async fn test_no_warning_when_no_group_with_a_threshold_names_a_locked_package() {
    let audit = audit(MAIN_AND_UNLOCKED_DEV, "", "medium", "critical").await;

    assert_eq!(
        (audit.exit_code, audit.failing_threshold.as_deref()),
        (Some(1), Some("medium")),
        "shared-lib is in no group, so the global threshold fails it\nstderr: {}",
        audit.stderr
    );
    assert!(
        !audit.stderr.contains(WARNING),
        "no group threshold applies to this lock, so there is nothing to warn about:\n{}",
        audit.stderr
    );
}
