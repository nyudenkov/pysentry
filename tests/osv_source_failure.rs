// SPDX-License-Identifier: MIT
//
// Regression guard: when OSV answered a vulnerability-details request with a 5xx or 429, the
// record came back as "no details", was never retried, and the source still returned the rest.
// The scan reported itself complete with the finding missing, and the partial database was
// cached for the full TTL, so the next scans of the same lock kept missing it after OSV
// recovered. A 404 or a body that does not parse still skips the record: a single bad OSV
// record must not fail every scan.
//
// Hermetic: `--service-url` points the OSV source at a stub server on 127.0.0.1, and every
// other host goes to a closed proxy port.

// Test helpers, not `#[test]` fns, so clippy's allow-expect-in-tests does not cover them.
#![allow(clippy::expect_used, clippy::unwrap_used)]

use std::collections::HashMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Command, Output};
use std::sync::{Arc, Mutex};
use tempfile::TempDir;

/// Answers a request path, given how many times this path was requested before.
type Handler = dyn Fn(&str, usize) -> (u16, String) + Send + Sync;

/// Statuses a [`Handler`] returns to break the connection instead of answering: close it
/// without a byte, or after part of the body.
const NO_ANSWER: u16 = 0;
const CUT_BODY: u16 = 1;

/// Serves OSV requests from `handler` until the test process exits. Returns the base URL.
fn start_stub(handler: Arc<Handler>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let hits: Mutex<HashMap<String, usize>> = Mutex::new(HashMap::new());
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let mut stream = stream.unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request_line = String::new();
            reader.read_line(&mut request_line).unwrap();
            let path = request_line
                .split_whitespace()
                .nth(1)
                .unwrap_or("")
                .to_string();
            let mut content_length = 0;
            loop {
                let mut header = String::new();
                reader.read_line(&mut header).unwrap();
                if header == "\r\n" || header.is_empty() {
                    break;
                }
                if let Some((name, value)) = header.split_once(':') {
                    if name.eq_ignore_ascii_case("content-length") {
                        content_length = value.trim().parse().unwrap();
                    }
                }
            }
            let mut body = vec![0; content_length];
            reader.read_exact(&mut body).unwrap();

            let seen = {
                let mut hits = hits.lock().unwrap();
                let count = hits.entry(path.clone()).or_insert(0);
                *count += 1;
                *count - 1
            };
            let (status, response) = handler(&path, seen);
            if status == NO_ANSWER {
                continue;
            }
            if status == CUT_BODY {
                write!(
                    stream,
                    "HTTP/1.1 200 Stub\r\nContent-Length: 500\r\n\r\n{{\"id\":"
                )
                .unwrap();
                continue;
            }
            write!(
                stream,
                "HTTP/1.1 {status} Stub\r\nContent-Type: application/json\r\n\
                 Content-Length: {}\r\nConnection: close\r\n\r\n{response}",
                response.len()
            )
            .unwrap();
        }
    });
    url
}

/// The batch answer: the queried package has the given OSV records.
fn querybatch(ids: &[&str]) -> (u16, String) {
    let vulns: Vec<String> = ids.iter().map(|id| format!(r#"{{"id":"{id}"}}"#)).collect();
    (
        200,
        format!(r#"{{"results":[{{"vulns":[{}]}}]}}"#, vulns.join(",")),
    )
}

/// A record that affects every django release below 9.0.
fn advisory(id: &str) -> (u16, String) {
    (
        200,
        format!(
            r#"{{"id":"{id}","summary":"stub","affected":[{{"package":{{"ecosystem":"PyPI","name":"django"}},"ranges":[{{"type":"ECOSYSTEM","events":[{{"introduced":"0"}},{{"fixed":"9.0"}}]}}]}}]}}"#
        ),
    )
}

/// Audits a one-package `uv.lock` (django 4.2.0) with the stub as the only source.
fn audit(service_url: &str, cache: &Path, max_retries: u32) -> Output {
    let project = TempDir::new().expect("project tempdir");
    std::fs::write(
        project.path().join("uv.lock"),
        "version = 1\nrequires-python = \">=3.9\"\n\n[[package]]\nname = \"django\"\n\
         version = \"4.2.0\"\nsource = { registry = \"https://pypi.org/simple\" }\n",
    )
    .expect("write uv.lock");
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
            "osv",
            "--service-url",
            service_url,
            "--format",
            "json",
            "--no-maintenance-check",
            "--no-ci-detect",
        ])
        .arg("--cache-dir")
        .arg(cache)
        .env("PYSENTRY_CONFIG", &config)
        .env_remove("PYSENTRY_NO_CONFIG")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        // Remove first: on Windows both names are one variable, and removing it last would
        // send the stub requests to the closed port.
        .env_remove("no_proxy")
        .env("NO_PROXY", "127.0.0.1")
        .output()
        .expect("run pysentry")
}

#[test]
fn test_failed_osv_record_fails_the_scan_and_is_not_cached() {
    let osv_healthy = Arc::new(Mutex::new(false));
    let healthy = Arc::clone(&osv_healthy);
    let url = start_stub(Arc::new(move |path, _| match path {
        "/querybatch" => querybatch(&["STUB-OSV-1", "STUB-OSV-2"]),
        "/vulns/STUB-OSV-1" => advisory("STUB-OSV-1"),
        "/vulns/STUB-OSV-2" if *healthy.lock().unwrap() => advisory("STUB-OSV-2"),
        _ => (500, String::new()),
    }));
    let cache = TempDir::new().expect("cache tempdir");

    let output = audit(&url, cache.path(), 0);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_eq!(
        output.status.code(),
        Some(2),
        "an OSV record answered with 500 is a failed scan, not a clean one\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("all vulnerability sources failed (first: osv)"),
        "stderr names the failed source:\n{stderr}"
    );

    // Same stub, same cache key: had the first run cached its partial database, this run
    // would read it and miss STUB-OSV-2 again.
    *osv_healthy.lock().unwrap() = true;
    let output = audit(&url, cache.path(), 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("STUB-OSV-1") && stdout.contains("STUB-OSV-2"),
        "after OSV recovers the scan sees both records:\n{stdout}"
    );
}

#[test]
fn test_osv_record_answered_502_is_retried() {
    let url = start_stub(Arc::new(|path, seen| match path {
        "/querybatch" => querybatch(&["STUB-OSV-1", "STUB-OSV-2"]),
        "/vulns/STUB-OSV-1" => advisory("STUB-OSV-1"),
        "/vulns/STUB-OSV-2" if seen > 0 => advisory("STUB-OSV-2"),
        _ => (502, String::new()),
    }));
    let cache = TempDir::new().expect("cache tempdir");

    let output = audit(&url, cache.path(), 1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.status.code(), Some(2), "stderr: {stderr}");
    assert!(
        stdout.contains("STUB-OSV-2"),
        "a 502 on a record is retried and the record is reported:\n{stdout}\nstderr: {stderr}"
    );
}

// One dropped connection among hundreds of record requests must not fail the source.
#[test]
fn test_osv_record_with_a_dropped_connection_is_retried() {
    let url = start_stub(Arc::new(|path, seen| match path {
        "/querybatch" => querybatch(&["STUB-OSV-1", "STUB-OSV-2"]),
        "/vulns/STUB-OSV-1" if seen > 0 => advisory("STUB-OSV-1"),
        "/vulns/STUB-OSV-2" if seen > 0 => advisory("STUB-OSV-2"),
        "/vulns/STUB-OSV-1" => (NO_ANSWER, String::new()),
        _ => (CUT_BODY, String::new()),
    }));
    let cache = TempDir::new().expect("cache tempdir");

    let output = audit(&url, cache.path(), 1);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.status.code(), Some(2), "stderr: {stderr}");
    assert!(
        stdout.contains("STUB-OSV-1") && stdout.contains("STUB-OSV-2"),
        "both records are asked for again and reported:\n{stdout}\nstderr: {stderr}"
    );
}

#[test]
fn test_missing_or_unparsable_osv_record_does_not_fail_the_scan() {
    let url = start_stub(Arc::new(|path, _| match path {
        "/querybatch" => querybatch(&["STUB-OSV-1", "STUB-OSV-2", "STUB-OSV-3"]),
        "/vulns/STUB-OSV-1" => advisory("STUB-OSV-1"),
        "/vulns/STUB-OSV-3" => (200, "not json".to_string()),
        _ => (404, String::new()),
    }));
    let cache = TempDir::new().expect("cache tempdir");

    let output = audit(&url, cache.path(), 0);
    let stdout = String::from_utf8_lossy(&output.stdout);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert_ne!(output.status.code(), Some(2), "stderr: {stderr}");
    let report: serde_json::Value = serde_json::from_str(&stdout).expect("stdout is the report");
    assert_eq!(
        report.get("partial"),
        Some(&serde_json::Value::Bool(false)),
        "stdout: {stdout}"
    );
    assert!(
        stdout.contains("STUB-OSV-1"),
        "the record that answered is still reported:\n{stdout}"
    );
}
