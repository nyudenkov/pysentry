// SPDX-License-Identifier: MIT

use crate::cache::CacheEntry;
use crate::types::{PackageName, Version};
use async_trait::async_trait;
use chrono::{DateTime, Utc};
use indicatif::{ProgressBar, ProgressStyle};
use reqwest::Client;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::str::FromStr;
use tracing::debug;

use super::retry::{is_http_error_retryable, retry_with_backoff};
use crate::{
    AuditCache, AuditError, Result, Severity, VersionRange, Vulnerability, VulnerabilityDatabase,
    VulnerabilityProvider,
};

/// URL for downloading the `PyPA` advisory database
const PYPA_ADVISORY_DB_URL: &str = "https://github.com/pypa/advisory-database/archive/main.zip";

/// `PyPA` Advisory Database YAML record
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PypaAdvisory {
    /// Unique vulnerability identifier
    pub id: String,

    /// Detailed description (`PyPA` uses 'details' instead of 'summary')
    pub details: String,

    /// Affected packages and versions
    pub affected: Vec<PypaAffected>,

    /// Reference URLs
    pub references: Vec<PypaReference>,

    /// CVE aliases and other identifiers
    #[serde(default)]
    pub aliases: Vec<String>,

    /// Publication timestamp
    pub published: Option<String>,

    /// Last modification timestamp
    pub modified: Option<String>,

    /// Withdrawn status
    #[serde(default)]
    pub withdrawn: Option<String>,

    /// Summary (optional, some `PyPA` records may have it)
    pub summary: Option<String>,

    /// Additional severity information
    #[serde(default)]
    pub severity: Vec<PypaSeverity>,

    /// Database-specific fields
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
}

/// Affected package information in `PyPA` format
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PypaAffected {
    /// Package information
    pub package: PypaPackage,

    /// Version ranges affected
    #[serde(default)]
    pub ranges: Vec<PypaRange>,

    /// Specific versions affected
    pub versions: Option<Vec<String>>,

    /// Ecosystem-specific database information
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,

    /// Ecosystem-specific fields
    #[serde(default)]
    pub ecosystem_specific: Option<serde_json::Value>,
}

/// Package information in `PyPA` format
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PypaPackage {
    /// Package ecosystem (e.g., "PyPI")
    pub ecosystem: String,

    /// Package name
    pub name: String,

    /// Package URL if available
    pub purl: Option<String>,
}

/// Version range specification in `PyPA` format
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PypaRange {
    /// Range type (e.g., "ECOSYSTEM")
    #[serde(rename = "type")]
    pub range_type: String,

    /// Repository URL for version control ranges
    pub repo: Option<String>,

    /// Events defining the range (introduced, fixed, etc.)
    pub events: Vec<PypaEvent>,

    /// Database-specific information
    #[serde(default)]
    pub database_specific: Option<serde_json::Value>,
}

/// A version event in a `PyPA` range
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PypaEvent {
    /// Version where event occurs
    pub introduced: Option<String>,

    /// Version where issue is fixed
    pub fixed: Option<String>,

    /// Last affected version
    pub last_affected: Option<String>,

    /// Version limit
    pub limit: Option<String>,
}

/// Reference information in `PyPA` format
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PypaReference {
    /// Reference type (e.g., "ADVISORY", "FIX", "WEB", "ARTICLE")
    #[serde(rename = "type")]
    pub ref_type: String,

    /// Reference URL
    pub url: String,
}

/// Severity information in `PyPA` format
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PypaSeverity {
    /// Severity type (e.g., `CVSS_V3`)
    #[serde(rename = "type")]
    pub severity_type: String,

    /// Severity score
    pub score: String,
}

/// Client for downloading `PyPA` advisory database
pub(super) struct PypaClient {
    client: Client,
    http_config: crate::config::HttpConfig,
}

impl PypaClient {
    /// Create a new `PyPA` client with HTTP configuration
    pub(super) fn new(http_config: crate::config::HttpConfig) -> Self {
        let client = Client::builder()
            .user_agent(format!("pysentry/{}", env!("CARGO_PKG_VERSION")))
            .timeout(std::time::Duration::from_secs(http_config.timeout))
            .connect_timeout(std::time::Duration::from_secs(http_config.connect_timeout))
            .build()
            .unwrap_or_else(|_| Client::new());

        Self {
            client,
            http_config,
        }
    }

    /// Download the `PyPA` advisory database ZIP file with retries and progress indication
    pub(super) async fn download_advisory_database(&self) -> Result<Vec<u8>> {
        retry_with_backoff(
            self.http_config.max_retries,
            self.http_config.retry_initial_backoff,
            self.http_config.retry_max_backoff,
            is_http_error_retryable,
            || self.download_with_progress(),
            "PyPA advisory database download",
        )
        .await
        .map_err(|err| AuditError::DatabaseDownloadDetailed {
            resource: "PyPA Advisory Database".to_string(),
            url: PYPA_ADVISORY_DB_URL.to_string(),
            source: Box::new(err),
        })
    }

    /// Download the database with progress indication
    async fn download_with_progress(&self) -> Result<Vec<u8>> {
        use futures::StreamExt;

        let response = self.client.get(PYPA_ADVISORY_DB_URL).send().await?;

        if !response.status().is_success() {
            return Err(match response.error_for_status() {
                Err(e) => AuditError::DatabaseDownload(Box::new(e)),
                // error_for_status() only yields Err for 4xx/5xx; a non-success status
                // that is not an error (e.g. a bare 3xx) must still surface as a failure.
                Ok(resp) => AuditError::other(format!(
                    "Unexpected non-error HTTP status {} downloading PyPA advisory database",
                    resp.status()
                )),
            });
        }

        let total_size = response.content_length();

        let pb = if self.http_config.show_progress {
            if let Some(size) = total_size {
                let bar = ProgressBar::new(size);
                // invariant: the template string is a compile-time constant known to be valid.
                #[allow(clippy::unwrap_used)]
                bar.set_style(
                    ProgressStyle::default_bar()
                        .template("{msg}\n{spinner:.green} [{elapsed_precise}] [{wide_bar:.cyan/blue}] {bytes}/{total_bytes} ({eta})")
                        .unwrap()
                        .progress_chars("#>-"),
                );
                bar.set_message("Downloading PyPA advisory database");
                Some(bar)
            } else {
                let bar = ProgressBar::new_spinner();
                bar.set_message("Downloading PyPA advisory database...");
                Some(bar)
            }
        } else {
            None
        };

        let mut downloaded: u64 = 0;
        let mut stream = response.bytes_stream();
        let mut bytes = Vec::new();

        while let Some(chunk) = stream.next().await {
            let chunk = chunk?;
            bytes.extend_from_slice(&chunk);
            downloaded += chunk.len() as u64;

            if let Some(ref bar) = pb {
                bar.set_position(downloaded);
            }
        }

        if let Some(bar) = pb {
            bar.finish_with_message("Downloaded PyPA advisory database");
        }

        Ok(bytes)
    }
}

impl Default for PypaClient {
    fn default() -> Self {
        Self::new(crate::config::HttpConfig::default())
    }
}

/// `PyPA` Advisory Database source for vulnerability data
pub struct PypaSource {
    cache: AuditCache,
    client: PypaClient,
    no_cache: bool,
    vulnerability_ttl: u64,
}

impl PypaSource {
    /// Create a new `PyPA` source with HTTP configuration
    pub fn new(
        cache: AuditCache,
        no_cache: bool,
        http_config: crate::config::HttpConfig,
        vulnerability_ttl: u64,
    ) -> Self {
        Self {
            cache,
            client: PypaClient::new(http_config),
            no_cache,
            vulnerability_ttl,
        }
    }

    /// Get cache entry for `PyPA` database
    fn cache_entry(&self) -> CacheEntry {
        // Versioned key: v0.4.5 changed this cache from a raw ZIP to JSON. Released versions
        // <= 0.4.4 read the unversioned "pypa" path as a ZIP and crash ("Could not find EOCD")
        // on JSON content. The suffix gives each format its own file so old and new versions
        // never collide on a shared cache; bump it on any future format change.
        // -v3: PackageName gained full PEP 503 normalization (dots collapse), so the
        // PackageName keys serialized into this payload changed. An old -v2 payload read by
        // a -v3 binary would miss dotted packages (e.g. zope.interface) — a silent false
        // negative — so the payload needs its own file.
        // -v4: non-PEP 440 range bounds (`2.10.0-NA`) are now parsed instead of dropped
        // (issue #180). The payload stores the parsed ranges, so a -v3 file would keep
        // the open-ended ranges and their false positives until it expires.
        // -v5: a range with several introduced/fixed pairs now stores one range per pair
        // instead of only the last pair. A -v4 file would keep the missing pairs, and the
        // findings they hide, until it expires.
        self.cache.database_entry("pypa-v5")
    }

    /// Download and parse `PyPA` advisory database, returning a pre-built VulnerabilityDatabase.
    /// On a cache hit the database is deserialized directly from JSON (fast path).
    /// On a cache miss the ZIP is downloaded, parsed, converted, and the JSON is written to cache.
    async fn download_and_parse_database(&self) -> Result<VulnerabilityDatabase> {
        use crate::cache::Freshness;
        use std::time::Duration;

        let cache_entry = self.cache_entry();
        let ttl = Duration::from_secs(self.vulnerability_ttl * 3600);

        let cache_is_fresh = if self.no_cache {
            false
        } else {
            matches!(cache_entry.freshness(ttl), Ok(Freshness::Fresh))
        };

        if cache_is_fresh {
            if let Ok(content) = fs_err::read(cache_entry.path()) {
                if let Ok(db) = serde_json::from_slice::<VulnerabilityDatabase>(&content) {
                    debug!(
                        "Using cached PyPA database (TTL: {} hours)",
                        self.vulnerability_ttl
                    );
                    return Ok(db);
                }
                // Cache exists but is in old ZIP format — fall through to re-download
                debug!("PyPA cache present but not in expected JSON format, re-downloading");
            }
        }

        debug!("Downloading PyPA advisory database (cache stale or missing)");
        let zip_data = self.client.download_advisory_database().await?;
        let advisories = self.parse_zip_database(&zip_data).await?;
        let db = Self::convert_advisories(advisories)?;

        if !self.no_cache && !db.is_empty() {
            match serde_json::to_vec(&db) {
                Ok(content) => {
                    if let Err(e) = cache_entry.write(&content).await {
                        tracing::warn!("Failed to write PyPA cache: {}", e);
                    }
                }
                Err(e) => {
                    tracing::warn!("Failed to serialize PyPA database for cache: {}", e);
                }
            }
        }

        Ok(db)
    }

    /// Parse `PyPA` advisory database from ZIP data
    async fn parse_zip_database(&self, zip_data: &[u8]) -> Result<Vec<PypaAdvisory>> {
        use std::io::{Cursor, Read};
        use zip::ZipArchive;

        let cursor = Cursor::new(zip_data);
        let mut archive =
            ZipArchive::new(cursor).map_err(|e| AuditError::Cache(anyhow::Error::from(e)))?;
        let mut advisories = Vec::new();
        let mut parsed_count = 0;
        let mut error_count = 0;

        debug!("Processing ZIP file with {} entries", archive.len());

        for i in 0..archive.len() {
            let mut file = archive
                .by_index(i)
                .map_err(|e| AuditError::Cache(anyhow::Error::from(e)))?;
            let filename = file
                .name()
                .map_err(|e| AuditError::Cache(anyhow::Error::from(e)))?
                .to_string();

            // Skip directories and non-YAML files
            if file.is_dir()
                || !std::path::Path::new(&filename)
                    .extension()
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml"))
            {
                continue;
            }

            // Only process PyPI advisories (skip other ecosystems)
            if !filename.contains("vulns/") {
                continue;
            }

            let mut content = String::new();
            file.read_to_string(&mut content)
                .map_err(|e| AuditError::Cache(anyhow::Error::from(e)))?;

            // Parse as PyPA YAML format
            match Self::parse_advisory(&content) {
                Ok(pypa_advisory) => {
                    // Only include PyPI advisories that have affected packages
                    let package_names = Self::extract_package_names(&pypa_advisory);
                    if !package_names.is_empty() {
                        advisories.push(pypa_advisory);
                        parsed_count += 1;
                    }
                }
                Err(e) => {
                    debug!("Failed to parse advisory from {}: {}", filename, e);
                    error_count += 1;
                }
            }
        }

        debug!(
            "Parsed {} PyPA advisories ({} errors) from ZIP file",
            parsed_count, error_count
        );

        Ok(advisories)
    }

    /// Parse a `PyPA` YAML advisory from string content
    pub fn parse_advisory(content: &str) -> Result<PypaAdvisory> {
        serde_yaml::from_str(content).map_err(|e| {
            AuditError::PypaAdvisoryParse("PyPA YAML parse error".to_string(), Box::new(e))
        })
    }

    /// Convert `PyPA` advisories to vulnerability database
    fn convert_advisories(advisories: Vec<PypaAdvisory>) -> Result<VulnerabilityDatabase> {
        let mut package_vulnerabilities: HashMap<String, Vec<Vulnerability>> = HashMap::new();

        for advisory in advisories {
            let package_names = Self::extract_package_names(&advisory);

            for package_name in package_names {
                let vulnerability = Self::to_vulnerability(&advisory, &package_name)?;
                package_vulnerabilities
                    .entry(package_name.to_string())
                    .or_default()
                    .push(vulnerability);
            }
        }

        Ok(VulnerabilityDatabase::from_package_map(
            package_vulnerabilities,
        ))
    }

    /// Convert `PyPA` advisory directly to internal Vulnerability format
    pub fn to_vulnerability(
        pypa: &PypaAdvisory,
        package_name: &PackageName,
    ) -> Result<Vulnerability> {
        let cvss_info = Self::extract_cvss_info(pypa);
        let severity = match cvss_info {
            Some((score, _)) => Severity::from_cvss_score(score),
            None => Severity::Unknown,
        };
        let cvss_score = cvss_info.map(|(score, _)| score);
        let cvss_version = cvss_info.map(|(_, version)| version);

        // Extract affected version ranges for the specific package
        let affected_versions = Self::extract_version_ranges(pypa, package_name)?;

        // Extract fixed versions for the specific package
        let fixed_versions = Self::extract_fixed_versions(pypa, package_name)?;

        // Extract reference URLs
        let references = pypa.references.iter().map(|r| r.url.clone()).collect();

        // Parse timestamps
        let published = pypa.published.as_ref().and_then(|s| {
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|dt| dt.with_timezone(&Utc))
        });

        let modified = pypa.modified.as_ref().and_then(|s| {
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|dt| dt.with_timezone(&Utc))
        });

        let withdrawn = pypa.withdrawn.as_ref().and_then(|s| {
            DateTime::parse_from_rfc3339(s)
                .ok()
                .map(|dt| dt.with_timezone(&Utc))
        });

        Ok(Vulnerability {
            id: pypa.id.clone(),
            summary: pypa.summary.clone().unwrap_or_else(|| {
                // Truncate details to create a summary if none exists
                let details = &pypa.details;
                let truncated = super::truncate_chars(details, 117);
                if truncated.len() < details.len() {
                    format!("{truncated}...")
                } else {
                    details.clone()
                }
            }),
            description: Some(pypa.details.clone()),
            severity,
            affected_versions,
            fixed_versions,
            references,
            cvss_score,
            cvss_version,
            published,
            modified,
            source: Some("pypa".to_string()),
            withdrawn,
            aliases: pypa.aliases.clone(),
        })
    }

    /// Extract CVSS score and version from `PyPA` advisory
    fn extract_cvss_info(pypa: &PypaAdvisory) -> Option<(f32, u8)> {
        super::extract_best_cvss_score(
            pypa.severity
                .iter()
                .filter(|sev| sev.severity_type.contains("CVSS"))
                .map(|sev| (sev.severity_type.as_str(), sev.score.as_str())),
        )
    }

    /// Extract version ranges from `PyPA` advisory for a specific package
    fn extract_version_ranges(
        pypa: &PypaAdvisory,
        package_name: &PackageName,
    ) -> Result<Vec<VersionRange>> {
        let mut ranges = Vec::new();

        for affected in &pypa.affected {
            // Check if this affected entry is for our package
            if affected.package.ecosystem != "PyPI" {
                continue;
            }

            let affected_package_name =
                PackageName::from_str(&affected.package.name).map_err(|e| {
                    AuditError::InvalidDependency(format!(
                        "Invalid package name {}: {}",
                        affected.package.name, e
                    ))
                })?;

            if affected_package_name != *package_name {
                continue;
            }

            // Add explicit versions as individual ranges
            if let Some(versions) = &affected.versions {
                for version_str in versions {
                    if let Ok(version) = Version::from_str(version_str) {
                        ranges.push(VersionRange {
                            min: Some(version.clone()),
                            max: Some(version.clone()),
                            constraint: format!("=={version}"),
                            max_inclusive: true,
                        });
                    }
                }
            }

            // Process version ranges
            for range in &affected.ranges {
                if range.range_type == "ECOSYSTEM" {
                    ranges.extend(Self::parse_pypa_range(range));
                }
            }
        }

        Ok(ranges)
    }

    /// Parse a `PyPA` range into our internal format: one range per `introduced`.
    fn parse_pypa_range(range: &PypaRange) -> Vec<VersionRange> {
        super::ranges_from_events(
            range.events.iter().map(|event| {
                (
                    event.introduced.as_deref(),
                    event.fixed.as_deref(),
                    event.last_affected.as_deref(),
                )
            }),
            |introduced| {
                if introduced == "0" {
                    Some(Version::new([0, 0, 0]))
                } else {
                    Version::from_str(introduced).ok()
                }
            },
        )
    }

    /// Extract fixed versions from `PyPA` advisory for a specific package
    fn extract_fixed_versions(
        pypa: &PypaAdvisory,
        package_name: &PackageName,
    ) -> Result<Vec<Version>> {
        let mut fixed_versions = Vec::new();

        for affected in &pypa.affected {
            // Check if this affected entry is for our package
            if affected.package.ecosystem != "PyPI" {
                continue;
            }

            let affected_package_name =
                PackageName::from_str(&affected.package.name).map_err(|e| {
                    AuditError::InvalidDependency(format!(
                        "Invalid package name {}: {}",
                        affected.package.name, e
                    ))
                })?;

            if affected_package_name != *package_name {
                continue;
            }

            for range in &affected.ranges {
                for event in &range.events {
                    if let Some(fixed) = &event.fixed {
                        // Strict on purpose: this walks GIT ranges too, and a lenient
                        // parse turns a commit hash into a version to upgrade to.
                        if let Ok(version) = Version::from_str(fixed) {
                            fixed_versions.push(version);
                        }
                    }
                }
            }
        }

        // Deduplicate and sort fixed versions
        fixed_versions.sort();
        fixed_versions.dedup();

        Ok(fixed_versions)
    }

    /// Extract package names from `PyPA` advisory
    pub fn extract_package_names(pypa: &PypaAdvisory) -> Vec<PackageName> {
        pypa.affected
            .iter()
            .filter_map(|affected| {
                if affected.package.ecosystem == "PyPI" {
                    PackageName::from_str(&affected.package.name).ok()
                } else {
                    None
                }
            })
            .collect()
    }

    /// Check if `PyPA` advisory affects a specific package
    pub fn affects_package(pypa: &PypaAdvisory, package_name: &PackageName) -> bool {
        pypa.affected.iter().any(|affected| {
            affected.package.ecosystem == "PyPI"
                && PackageName::from_str(&affected.package.name)
                    .map(|name| name == *package_name)
                    .unwrap_or(false)
        })
    }
}

#[async_trait]
impl VulnerabilityProvider for PypaSource {
    fn name(&self) -> &'static str {
        "pypa"
    }

    async fn fetch_vulnerabilities(
        &self,
        _packages: &[(String, String)],
    ) -> Result<VulnerabilityDatabase> {
        #[cfg(feature = "hotpath")]
        let _hp_wall =
            hotpath::MeasurementGuardSync::new("pypa::fetch_vulnerabilities", false, false);
        self.download_and_parse_database().await
    }
}

#[cfg(test)]
mod tests {
    // Indexing into fixtures/parsed results is the norm in tests; a panic on a
    // bad index is an acceptable test failure.
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use chrono::Datelike;
    use std::str::FromStr;
    use tempfile::TempDir;
    fn create_test_cache() -> AuditCache {
        let temp_dir = TempDir::new().unwrap();
        AuditCache::new(temp_dir.path().to_path_buf())
    }

    fn create_test_http_config() -> crate::config::HttpConfig {
        crate::config::HttpConfig::default()
    }

    #[test]
    fn test_pypa_advisory_parsing() {
        let yaml = r#"
id: PYSEC-2007-1
details: The internationalization (i18n) framework in Django 0.91, 0.95, 0.95.1, and 0.96, and as used in other products such as PyLucid, when the USE_I18N option and the i18n component are enabled, allows remote attackers to cause a denial of service (memory consumption) via many HTTP requests with large Accept-Language headers.
affected:
- package:
    name: django
    ecosystem: PyPI
    purl: pkg:pypi/django
  ranges:
  - type: ECOSYSTEM
    events:
    - introduced: "0"
    - fixed: "1.1"
  versions:
  - 1.0.1
  - 1.0.2
  - 1.0.3
  - 1.0.4
references:
- type: ARTICLE
  url: http://www.djangoproject.com/weblog/2007/oct/26/security-fix
- type: ADVISORY
  url: http://secunia.com/advisories/27435
aliases:
- CVE-2007-5712
modified: "2021-07-15T02:22:07.728618Z"
published: "2007-10-30T19:46:00Z"
"#;

        let _source = PypaSource::new(create_test_cache(), true, create_test_http_config(), 48);

        let advisory = PypaSource::parse_advisory(yaml).unwrap();
        assert_eq!(advisory.id, "PYSEC-2007-1");
        assert!(advisory.details.contains("Django"));
        assert_eq!(advisory.affected.len(), 1);
        assert_eq!(advisory.aliases.len(), 1);
        assert_eq!(advisory.aliases[0], "CVE-2007-5712");
    }

    #[test]
    fn test_package_name_extraction() {
        let yaml = r"
id: TEST-1
details: Test
affected:
- package:
    ecosystem: PyPI
    name: django
- package:
    ecosystem: npm
    name: not-python
- package:
    ecosystem: PyPI
    name: flask
references: []
";

        let _source = PypaSource::new(create_test_cache(), true, create_test_http_config(), 48);

        let pypa_advisory = PypaSource::parse_advisory(yaml).unwrap();
        let package_names = PypaSource::extract_package_names(&pypa_advisory);

        assert_eq!(package_names.len(), 2);
        assert!(package_names.contains(&PackageName::from_str("django").unwrap()));
        assert!(package_names.contains(&PackageName::from_str("flask").unwrap()));
    }

    #[test]
    fn test_package_name_extraction_with_invalid_names() {
        let yaml = r"
id: TEST-INVALID
details: Test with invalid package names
affected:
- package:
    ecosystem: PyPI
    name: valid-package
- package:
    ecosystem: PyPI
    name: invalid-package-with-@#$%^&*()
- package:
    ecosystem: PyPI
    name: another-valid-package
references: []
";

        let _source = PypaSource::new(create_test_cache(), true, create_test_http_config(), 48);

        let pypa_advisory = PypaSource::parse_advisory(yaml).unwrap();
        let package_names = PypaSource::extract_package_names(&pypa_advisory);

        // Should only extract valid package names, ignoring invalid ones
        assert_eq!(package_names.len(), 2);
        assert!(package_names.contains(&PackageName::from_str("valid-package").unwrap()));
        assert!(package_names.contains(&PackageName::from_str("another-valid-package").unwrap()));
    }

    #[test]
    fn test_package_name_extraction_filters_non_pypi() {
        let yaml = r"
id: TEST-ECOSYSTEMS
details: Test with multiple ecosystems
affected:
- package:
    ecosystem: PyPI
    name: django
- package:
    ecosystem: npm
    name: express
- package:
    ecosystem: Go
    name: gorilla/mux
- package:
    ecosystem: PyPI
    name: flask
- package:
    ecosystem: Maven
    name: org.springframework:spring-core
references: []
";

        let _source = PypaSource::new(create_test_cache(), true, create_test_http_config(), 48);

        let pypa_advisory = PypaSource::parse_advisory(yaml).unwrap();
        let package_names = PypaSource::extract_package_names(&pypa_advisory);

        // Should only extract PyPI packages
        assert_eq!(package_names.len(), 2);
        assert!(package_names.contains(&PackageName::from_str("django").unwrap()));
        assert!(package_names.contains(&PackageName::from_str("flask").unwrap()));
    }

    #[test]
    fn test_to_vulnerability_conversion() {
        let yaml = "
id: PYSEC-2025-TEST
details: Test vulnerability conversion
affected:
- package:
    ecosystem: PyPI
    name: requests
  ranges:
  - type: ECOSYSTEM
    events:
    - introduced: \"2.0.0\"
    - fixed: \"2.31.0\"
references:
- type: ADVISORY
  url: https://example.com/advisory
aliases:
- CVE-2024-12345
modified: \"2025-01-14T21:22:18.665005Z\"
published: \"2025-01-14T19:15:32Z\"
";

        let _source = PypaSource::new(create_test_cache(), true, create_test_http_config(), 48);

        let pypa_advisory = PypaSource::parse_advisory(yaml).unwrap();
        let package_name = PackageName::from_str("requests").unwrap();
        let vulnerability = PypaSource::to_vulnerability(&pypa_advisory, &package_name).unwrap();

        // Verify conversion
        assert_eq!(vulnerability.id, "PYSEC-2025-TEST");
        assert_eq!(vulnerability.summary, "Test vulnerability conversion");
        assert_eq!(
            vulnerability.description,
            Some("Test vulnerability conversion".to_string())
        );
        assert_eq!(vulnerability.source, Some("pypa".to_string()));
        assert_eq!(vulnerability.references.len(), 1);
        assert_eq!(vulnerability.withdrawn, None);
    }

    #[test]
    fn test_withdrawn_vulnerability_parsing() {
        let yaml = r#"
id: PYSEC-2022-43059
details: Test withdrawn vulnerability
affected:
- package:
    ecosystem: PyPI
    name: aiohttp
  ranges:
  - type: ECOSYSTEM
    events:
    - introduced: "0"
    - fixed: "3.8.3"
references:
- type: ADVISORY
  url: https://github.com/pypa/advisory-database/pull/169/files
modified: "2023-11-08T01:00:00Z"
published: "2022-12-07T00:00:00Z"
withdrawn: "2023-11-08T00:54:24Z"
"#;

        let _source = PypaSource::new(create_test_cache(), true, create_test_http_config(), 48);

        let pypa_advisory = PypaSource::parse_advisory(yaml).unwrap();
        let package_name = PackageName::from_str("aiohttp").unwrap();
        let vulnerability = PypaSource::to_vulnerability(&pypa_advisory, &package_name).unwrap();

        // Verify withdrawal parsing
        assert_eq!(vulnerability.id, "PYSEC-2022-43059");
        assert!(vulnerability.withdrawn.is_some());

        let withdrawn_date = vulnerability.withdrawn.unwrap();
        assert_eq!(withdrawn_date.year(), 2023);
        assert_eq!(withdrawn_date.month(), 11);
        assert_eq!(withdrawn_date.day(), 8);
    }

    #[test]
    fn test_explicit_version_range_matches_exact_version() {
        let range = VersionRange {
            min: Some(Version::from_str("1.0.3").unwrap()),
            max: Some(Version::from_str("1.0.3").unwrap()),
            constraint: "==1.0.3".to_string(),
            max_inclusive: true,
        };
        assert!(range.contains(&Version::from_str("1.0.3").unwrap()));
    }

    #[test]
    fn test_explicit_version_range_does_not_match_adjacent() {
        let range = VersionRange {
            min: Some(Version::from_str("1.0.3").unwrap()),
            max: Some(Version::from_str("1.0.3").unwrap()),
            constraint: "==1.0.3".to_string(),
            max_inclusive: true,
        };
        assert!(!range.contains(&Version::from_str("1.0.2").unwrap()));
        assert!(!range.contains(&Version::from_str("1.0.4").unwrap()));
    }

    #[test]
    fn test_pypa_last_affected_range() {
        let range = PypaRange {
            range_type: "ECOSYSTEM".to_string(),
            repo: None,
            events: vec![
                PypaEvent {
                    introduced: Some("1.0.0".to_string()),
                    fixed: None,
                    last_affected: None,
                    limit: None,
                },
                PypaEvent {
                    introduced: None,
                    fixed: None,
                    last_affected: Some("1.8.0".to_string()),
                    limit: None,
                },
            ],
            database_specific: None,
        };

        let version_range = &PypaSource::parse_pypa_range(&range)[0];
        assert!(version_range.max_inclusive);
        assert!(version_range.constraint.contains("<="));
        assert!(version_range.contains(&Version::from_str("1.8.0").unwrap()));
        assert!(!version_range.contains(&Version::from_str("1.8.1").unwrap()));
    }

    fn range_with_last_affected(last_affected: &[&str]) -> PypaRange {
        let mut events = vec![PypaEvent {
            introduced: Some("0".to_string()),
            fixed: None,
            last_affected: None,
            limit: None,
        }];
        events.extend(last_affected.iter().map(|raw| PypaEvent {
            introduced: None,
            fixed: None,
            last_affected: Some((*raw).to_string()),
            limit: None,
        }));
        PypaRange {
            range_type: "ECOSYSTEM".to_string(),
            repo: None,
            events,
            database_specific: None,
        }
    }

    #[test]
    fn test_non_pep440_last_affected_still_bounds_the_range() {
        // Issue #180: PYSEC-2024-266 carries `last_affected: 2.10.0-NA`. Dropping the
        // bound left the range open-ended and flagged apache-airflow 3.4.0.
        let version_range =
            &PypaSource::parse_pypa_range(&range_with_last_affected(&["2.10.0-NA"]))[0];

        assert!(version_range.contains(&Version::from_str("2.10.0").unwrap()));
        assert!(!version_range.contains(&Version::from_str("2.10.1").unwrap()));
        assert!(!version_range.contains(&Version::from_str("3.4.0").unwrap()));
    }

    #[test]
    fn test_highest_last_affected_is_the_ceiling() {
        // PYSEC-2024-264 lists the release and its pre-releases as separate events.
        let version_range = &PypaSource::parse_pypa_range(&range_with_last_affected(&[
            "2.9.0-NA",
            "2.9.0-beta1",
            "2.9.0-rc3",
        ]))[0];

        assert!(version_range.contains(&Version::from_str("2.9.0").unwrap()));
        assert!(!version_range.contains(&Version::from_str("2.9.1").unwrap()));
    }

    fn range_with_events(events: &[(&str, &str)]) -> PypaRange {
        PypaRange {
            range_type: "ECOSYSTEM".to_string(),
            repo: None,
            events: events
                .iter()
                .map(|(kind, raw)| PypaEvent {
                    introduced: (*kind == "introduced").then(|| (*raw).to_string()),
                    fixed: (*kind == "fixed").then(|| (*raw).to_string()),
                    last_affected: (*kind == "last_affected").then(|| (*raw).to_string()),
                    limit: None,
                })
                .collect(),
            database_specific: None,
        }
    }

    fn affected_by(ranges: &[VersionRange], version: &str) -> bool {
        let version = Version::from_str(version).unwrap();
        ranges.iter().any(|range| range.contains(&version))
    }

    #[test]
    fn test_every_introduced_fixed_pair_is_kept() {
        // PYSEC-2026-2412 (cinder) has no `versions` list. One min/max pair for the whole
        // range kept only `>=8.0.0,<9.0.0` and missed cinder 7.0.1.
        let ranges = PypaSource::parse_pypa_range(&range_with_events(&[
            ("introduced", "0"),
            ("fixed", "7.0.2"),
            ("introduced", "8.0.0"),
            ("fixed", "9.0.0"),
        ]));

        assert_eq!(ranges.len(), 2);
        assert!(affected_by(&ranges, "7.0.1"));
        assert!(!affected_by(&ranges, "7.0.2"));
        assert!(affected_by(&ranges, "8.5.0"));
        assert!(!affected_by(&ranges, "9.0.0"));
    }

    #[test]
    fn test_trailing_introduced_stays_open() {
        // PYSEC-2026-733 (plone): the last pair has no fix. One min/max pair built
        // `>=2.1.0,<2.0.6`, which no version satisfies.
        let ranges = PypaSource::parse_pypa_range(&range_with_events(&[
            ("introduced", "0"),
            ("fixed", "2.0.6"),
            ("introduced", "2.1.0"),
        ]));

        assert!(affected_by(&ranges, "2.0.5"));
        assert!(!affected_by(&ranges, "2.0.6"));
        assert!(affected_by(&ranges, "6.0.0"));
    }

    #[test]
    fn test_pairs_listed_out_of_version_order() {
        // PYSEC-2018-42 lists `2.5`..`2.5.5` before `2.4`..`2.4.5.0`, and a `last_affected`
        // pair after a `fixed` one must still bound its own pair.
        let ranges = PypaSource::parse_pypa_range(&range_with_events(&[
            ("introduced", "2.5"),
            ("fixed", "2.5.5"),
            ("introduced", "2.4"),
            ("fixed", "2.4.5.0"),
            ("introduced", "3.0"),
            ("last_affected", "3.1"),
        ]));

        assert!(affected_by(&ranges, "2.4.1"));
        assert!(!affected_by(&ranges, "2.4.5"));
        assert!(affected_by(&ranges, "2.5.4"));
        assert!(!affected_by(&ranges, "2.5.5"));
        assert!(affected_by(&ranges, "3.1"));
        assert!(!affected_by(&ranges, "3.1.1"));
    }

    #[test]
    fn test_second_introduced_in_an_open_pair_lowers_its_start() {
        // No record in the PyPA snapshot has this shape; the range used to start at the
        // last `introduced`, so keeping the first one would lose 1.0..2.0.
        let ranges = PypaSource::parse_pypa_range(&range_with_events(&[
            ("introduced", "2.0"),
            ("introduced", "1.0"),
            ("fixed", "3.0"),
        ]));

        assert!(affected_by(&ranges, "1.5"));
        assert!(affected_by(&ranges, "2.5"));
        assert!(!affected_by(&ranges, "0.9"));
        assert!(!affected_by(&ranges, "3.0"));
    }

    #[test]
    fn test_git_commit_hash_is_not_a_fixed_version() {
        // GIT ranges carry commit hashes. One that starts with digits must not become
        // a fix suggestion ("upgrade to 29943546343").
        let yaml = r#"
id: TEST-GIT
details: Test
affected:
- package:
    ecosystem: PyPI
    name: example
  ranges:
  - type: GIT
    repo: https://example.com/example.git
    events:
    - introduced: "0"
    - fixed: 29943546343c92334e8518695a11fc0e2ceea68b
  - type: ECOSYSTEM
    events:
    - introduced: "0"
    - fixed: "1.2.3"
references: []
"#;
        let advisory = PypaSource::parse_advisory(yaml).unwrap();
        let fixed_versions = PypaSource::extract_fixed_versions(
            &advisory,
            &PackageName::from_str("example").unwrap(),
        )
        .unwrap();

        assert_eq!(fixed_versions, vec![Version::from_str("1.2.3").unwrap()]);
    }
}
