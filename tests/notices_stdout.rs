// SPDX-License-Identifier: MIT
//
// Regression guard: outside CI the audit printed its feedback footer (once a day) and remote
// notices with `println!` after the report, whatever the format, so `--format json > file`
// was not valid JSON. Notices now accompany the human report, or a machine report written to
// a file with `--output`; a machine-format run to stdout must not use up the once-a-day footer.
//
// Hermetic: the project has no packages and `--sources pypi` makes one request per package,
// the update check is recorded as done today and the notifications cache is fresh, so nothing
// is fetched; the proxy variables point at a closed port in case something tries anyway.
//
// The seeded notice is show-once, so a machine-format run that marked it shown would hide it
// from the human run that follows.
//
// skipped: the CI branches (GitHub Actions annotations, other CI kinds) and the update check,
// which needs the network; add when that block changes again.

// Test helpers, not `#[test]` fns, so clippy's allow-expect-in-tests does not cover them.
#![allow(clippy::expect_used)]

use pysentry::AuditCache;
use std::path::Path;
use std::process::Command;
use tempfile::TempDir;

const FOOTER: &str = "Found a bug? Have ideas for improvements?";
const NOTICE_TITLE: &str = "Seeded test notice";

async fn seeded_cache() -> TempDir {
    let dir = TempDir::new().expect("cache tempdir");
    let cache = AuditCache::new(dir.path().to_path_buf());
    cache
        .record_update_check()
        .await
        .expect("record update check");
    let notifications = format!(
        r#"{{"schema_version":1,"notifications":[{{"id":"seeded","title":"{NOTICE_TITLE}","message":"active","url":null,"starts_at":"2000-01-01T00:00:00Z","expires_at":"2999-01-01T00:00:00Z","show_once":true}}]}}"#
    );
    cache
        .notifications_cache_entry()
        .write(notifications.as_bytes())
        .await
        .expect("seed notifications cache");
    dir
}

fn empty_project() -> TempDir {
    let dir = TempDir::new().expect("project tempdir");
    std::fs::write(
        dir.path().join("pylock.toml"),
        "lock-version = \"1.0\"\ncreated-by = \"test\"\npackages = []\n",
    )
    .expect("write pylock.toml");
    dir
}

/// `format` goes on the command line; without it the format comes from `config`
/// (`PYSENTRY_CONFIG`), the other entry path for the same option.
fn audit_stdout(
    project: &Path,
    cache: &Path,
    format: Option<&str>,
    config: Option<&Path>,
) -> String {
    audit_stdout_with_output(project, cache, format, config, None)
}

/// `output` is the `--output` file: the report goes there and stdout carries only notices.
fn audit_stdout_with_output(
    project: &Path,
    cache: &Path,
    format: Option<&str>,
    config: Option<&Path>,
    output: Option<&Path>,
) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pysentry"));
    command
        .arg(project)
        .args(["--sources", "pypi", "--no-ci-detect"])
        .arg("--cache-dir")
        .arg(cache)
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9");
    if let Some(format) = format {
        command.args(["--format", format]);
    }
    if let Some(output) = output {
        command.arg("--output").arg(output);
    }
    match config {
        Some(config) => command
            .env("PYSENTRY_CONFIG", config)
            .env_remove("PYSENTRY_NO_CONFIG"),
        None => command.env("PYSENTRY_NO_CONFIG", "1"),
    };
    let output = command.output().expect("run pysentry");
    assert_eq!(
        output.status.code(),
        Some(0),
        "audit of an empty project exits 0; stderr: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).expect("stdout is UTF-8")
}

#[tokio::test]
async fn test_machine_formats_keep_notices_out_of_stdout() {
    let project = empty_project();

    for format in ["json", "sarif", "markdown"] {
        let cache = seeded_cache().await;
        let stdout = audit_stdout(project.path(), cache.path(), Some(format), None);

        assert!(
            !stdout.contains(FOOTER) && !stdout.contains(NOTICE_TITLE),
            "{format}: notices must stay out of machine output:\n{stdout}"
        );
        if format != "markdown" {
            serde_json::from_str::<serde_json::Value>(&stdout)
                .unwrap_or_else(|e| panic!("{format}: stdout is not one JSON document: {e}"));
        }

        // The skipped footer is still due: the next human run of the day shows it.
        let human = audit_stdout(project.path(), cache.path(), Some("human"), None);
        assert!(
            human.contains(FOOTER) && human.contains(NOTICE_TITLE),
            "{format}: the human report after it still carries the notices:\n{human}"
        );
    }
}

#[tokio::test]
async fn test_machine_format_written_to_file_keeps_notices_on_stdout() {
    let project = empty_project();
    let cache = seeded_cache().await;
    let output_dir = TempDir::new().expect("output tempdir");
    let report_path = output_dir.path().join("report.json");

    let stdout = audit_stdout_with_output(
        project.path(),
        cache.path(),
        Some("json"),
        None,
        Some(&report_path),
    );

    assert!(
        stdout.contains(FOOTER) && stdout.contains(NOTICE_TITLE),
        "the report is in the file, so stdout still carries the notices:\n{stdout}"
    );
    let report = std::fs::read_to_string(&report_path).expect("read report file");
    serde_json::from_str::<serde_json::Value>(&report)
        .unwrap_or_else(|e| panic!("the report file is not one JSON document: {e}"));
}

#[tokio::test]
async fn test_config_file_json_format_keeps_notices_out_of_stdout() {
    let project = empty_project();
    let cache = seeded_cache().await;
    let config_dir = TempDir::new().expect("config tempdir");
    let config = config_dir.path().join("pysentry.toml");
    std::fs::write(&config, "version = 1\n\n[defaults]\nformat = \"json\"\n")
        .expect("write config");

    let stdout = audit_stdout(project.path(), cache.path(), None, Some(&config));

    assert!(
        !stdout.contains(FOOTER) && !stdout.contains(NOTICE_TITLE),
        "format = \"json\" from a config file must keep notices out of stdout:\n{stdout}"
    );
    serde_json::from_str::<serde_json::Value>(&stdout)
        .unwrap_or_else(|e| panic!("stdout is not one JSON document: {e}"));
}
