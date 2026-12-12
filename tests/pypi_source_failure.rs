// SPDX-License-Identifier: MIT
//
// Regression guard: the PyPI source counted failed package lookups, logged them and still
// returned an empty database, so with the network down `--sources pypi` printed zero findings
// and exited 0. Its requests were also never retried: the error was wrapped in a variant the
// retry predicate does not recognise.
//
// Hermetic: the proxy variables point at a closed port, so every request is refused at once.
//
// skipped: a lookup that fails while others answer, a 404, and a failed cache write after a
// good answer, which all need a server that answers; add when a mock HTTP server joins the
// dev-dependencies.

// Test helpers, not `#[test]` fns, so clippy's allow-expect-in-tests does not cover them.
#![allow(clippy::expect_used)]

use std::process::{Command, Output};
use tempfile::TempDir;

/// Audits a one-package `uv.lock` with PyPI as the only source and the network closed.
fn audit_with_unreachable_pypi(max_retries: u32, extra_args: &[&str]) -> Output {
    let project = TempDir::new().expect("project tempdir");
    std::fs::write(
        project.path().join("uv.lock"),
        "version = 1\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"django\"\n\
         version = \"4.2.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
    )
    .expect("write uv.lock");
    let cache = TempDir::new().expect("cache tempdir");
    let config_dir = TempDir::new().expect("config tempdir");
    let config = config_dir.path().join("pysentry.toml");
    std::fs::write(
        &config,
        format!("version = 1\n\n[http]\nmax_retries = {max_retries}\nretry_initial_backoff = 1\n"),
    )
    .expect("write config");

    Command::new(env!("CARGO_BIN_EXE_pysentry"))
        .arg(project.path())
        .args([
            "--sources",
            "pypi",
            "--format",
            "json",
            "--no-maintenance-check",
            "--no-ci-detect",
        ])
        .args(extra_args)
        .arg("--cache-dir")
        .arg(cache.path())
        .env("PYSENTRY_CONFIG", &config)
        .env_remove("PYSENTRY_NO_CONFIG")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        // A NO_PROXY from the environment would let the request past the closed port.
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .expect("run pysentry")
}

#[test]
fn test_unreachable_pypi_fails_the_scan() {
    let output = audit_with_unreachable_pypi(0, &[]);

    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(2),
        "an unanswered PyPI lookup is a failed scan, not a clean one\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("all vulnerability sources failed (first: pypi)"),
        "stderr names the failed source:\n{stderr}"
    );
}

#[test]
fn test_refused_pypi_connection_is_retried() {
    // One retry after a one-second backoff; the retry is visible only in the debug log.
    let output = audit_with_unreachable_pypi(1, &["-vvv"]);

    let log = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert_eq!(output.status.code(), Some(2), "log: {log}");
    assert!(
        log.contains("PyPI query for django 4.2.0 failed (attempt 1/2)"),
        "a refused connection is retried before the source gives up:\n{log}"
    );
}
