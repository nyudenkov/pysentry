// SPDX-License-Identifier: MIT

use crate::{AuditError, Result};
use std::future::Future;
use tokio::time::{sleep, Duration};
use tracing::debug;

/// Execute an async operation with exponential backoff retry logic
///
/// This is a generic retry mechanism that can wrap any async operation.
/// It implements exponential backoff with configurable parameters.
///
/// # Arguments
/// * `max_retries` - Maximum number of retry attempts (0 = no retries)
/// * `initial_backoff` - Initial backoff duration in seconds
/// * `max_backoff` - Maximum backoff duration in seconds (cap)
/// * `is_retryable` - Function to determine if an error should trigger retry
/// * `operation` - Async operation to execute (can be called multiple times)
/// * `context` - Description of operation for logging
///
/// # Example
/// ```ignore
/// let result = retry_with_backoff(
///     3,  // max retries
///     1,  // 1s initial backoff
///     60, // 60s max backoff
///     |err| matches!(err, AuditError::Http(_)),
///     || async { fetch_data().await },
///     "fetch vulnerability data"
/// ).await;
/// ```
pub async fn retry_with_backoff<F, Fut, T>(
    max_retries: u32,
    initial_backoff: u64,
    max_backoff: u64,
    is_retryable: impl Fn(&AuditError) -> bool,
    mut operation: F,
    context: &str,
) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: Future<Output = Result<T>>,
{
    let mut attempt = 0;

    loop {
        attempt += 1;

        match operation().await {
            Ok(result) => return Ok(result),
            Err(err) if attempt <= max_retries && is_retryable(&err) => {
                let backoff_secs =
                    std::cmp::min(initial_backoff * 2_u64.pow(attempt - 1), max_backoff);

                debug!(
                    "{} failed (attempt {}/{}): {}. Retrying in {}s...",
                    context,
                    attempt,
                    max_retries + 1,
                    err,
                    backoff_secs
                );

                sleep(Duration::from_secs(backoff_secs)).await;
            }
            Err(err) => return Err(err),
        }
    }
}

/// Check if an error is retryable (transient network issues)
///
/// This is the standard retry policy for HTTP operations:
/// - Timeouts (connection or read)
/// - Requests that got no answer (refused or dropped connection)
/// - Connections dropped while the body was being read
/// - Rate limiting (429)
/// - Server errors that are usually transient (500, 502, 503, 504)
pub fn is_http_error_retryable(err: &AuditError) -> bool {
    match err {
        AuditError::Http(e) => {
            e.is_timeout()
                || e.is_request()
                || is_interrupted_body(e)
                || e.status()
                    .is_some_and(|s| matches!(s.as_u16(), 429 | 500 | 502 | 503 | 504))
        }
        _ => false,
    }
}

/// Whether the connection broke while the response body was being read. reqwest gives a body
/// that arrived whole but is not valid JSON the same kind (`is_decode`); asking for that one
/// again returns the same answer.
fn is_interrupted_body(err: &reqwest::Error) -> bool {
    (err.is_body() || err.is_decode())
        && !std::error::Error::source(err).is_some_and(|source| source.is::<serde_json::Error>())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// The error a provider builds from a real response with this status.
    async fn status_error(client: &reqwest::Client, status: u16) -> AuditError {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 1024]).unwrap();
            write!(stream, "HTTP/1.1 {status} X\r\nContent-Length: 0\r\n\r\n").unwrap();
        });
        let response = client.get(url).send().await.unwrap();
        server.join().unwrap();
        AuditError::Http(response.error_for_status().unwrap_err())
    }

    #[tokio::test]
    async fn test_retryable_error_statuses() {
        // A proxy from the environment would answer instead of the listener.
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let mut retried = Vec::new();
        for status in [
            400, 401, 403, 404, 408, 410, 429, 500, 501, 502, 503, 504, 505, 507, 522,
        ] {
            if is_http_error_retryable(&status_error(&client, status).await) {
                retried.push(status);
            }
        }
        assert_eq!(retried, [429, 500, 502, 503, 504]);
    }

    /// The error a provider gets reading JSON from a server that sends `response` and closes.
    async fn read_error(client: &reqwest::Client, response: &'static str) -> AuditError {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        let server = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let _ = stream.read(&mut [0; 1024]).unwrap();
            stream.write_all(response.as_bytes()).unwrap();
        });
        let result = match client.get(url).send().await {
            Ok(response) => response.json::<serde_json::Value>().await,
            Err(e) => Err(e),
        };
        server.join().unwrap();
        AuditError::Http(result.unwrap_err())
    }

    #[tokio::test]
    async fn test_dropped_connection_is_retryable_but_bad_json_is_not() {
        let client = reqwest::Client::builder().no_proxy().build().unwrap();
        let retryable = |err: AuditError| is_http_error_retryable(&err);

        // Closed before the answer, inside the headers, and inside the body.
        assert!(retryable(read_error(&client, "").await));
        assert!(retryable(
            read_error(&client, "HTTP/1.1 200 X\r\nCont").await
        ));
        let cut_body = "HTTP/1.1 200 X\r\nContent-Length: 50\r\n\r\n{\"id\":";
        assert!(retryable(read_error(&client, cut_body).await));

        // A complete body that is not JSON: asking again gives the same answer.
        let not_json = "HTTP/1.1 200 X\r\nContent-Length: 8\r\n\r\nnot json";
        assert!(!retryable(read_error(&client, not_json).await));
    }
}
