// SPDX-License-Identifier: MIT

use super::storage::{Cache, CacheBucket, CacheEntry, Freshness};
use crate::types::{PackageName, ResolutionCacheEntry, ResolverType};
use anyhow::Result;
use chrono::{DateTime, Utc};
use rustc_hash::FxHasher;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::hash::Hasher;
use std::str::FromStr;
use std::time::Duration;

/// Format version embedded in resolution cache filenames. The cached payload is a
/// `ResolutionCacheEntry` serialized as JSON; releases with an incompatible shape would
/// otherwise read each other's files as a silent miss. Versioning the name gives each
/// format its own file so old and new binaries never collide on a shared cache. Bump this
/// on any change to `ResolutionCacheEntry`'s serialized form.
const RESOLUTION_CACHE_FORMAT_VERSION: &str = "v1";

#[derive(Debug, Serialize, Deserialize)]
pub struct DatabaseMetadata {
    pub last_updated: DateTime<Utc>,
    pub version: String,
    pub advisory_count: usize,
}

pub struct AuditCache {
    cache: Cache,
}

/// A bad parse at the current versioned key means a corrupt/old-format file; return it as a
/// miss so the caller refreshes the entry instead of leaking a raw serde error to the user.
fn parse_or_miss<T: serde::de::DeserializeOwned>(
    content: &[u8],
    path: &std::path::Path,
    kind: &str,
    action: &str,
) -> Option<T> {
    serde_json::from_slice(content)
        .map_err(|error| {
            tracing::warn!(
                "{kind} cache file {path:?} is in an old/unknown format, will be {action}: {error}"
            );
        })
        .ok()
}

impl AuditCache {
    pub fn new(cache_dir: std::path::PathBuf) -> Self {
        Self {
            cache: Cache::new(cache_dir),
        }
    }

    pub fn database_entry(&self, source: &str) -> CacheEntry {
        self.cache.entry(
            CacheBucket::VulnerabilityDatabase,
            &format!("{source}-database"),
        )
    }

    pub fn metadata_entry(&self) -> CacheEntry {
        self.cache.entry(CacheBucket::VulnerabilityDatabase, "meta")
    }

    pub fn index_entry(&self) -> CacheEntry {
        self.cache
            .entry(CacheBucket::VulnerabilityDatabase, "index")
    }

    pub fn should_refresh(&self, ttl_hours: u64) -> Result<bool> {
        let meta_entry = self.metadata_entry();
        let ttl = Duration::from_secs(ttl_hours * 3600);

        match meta_entry.freshness(ttl) {
            Ok(Freshness::Fresh) => Ok(false),
            _ => Ok(true), // Stale or doesn't exist
        }
    }

    pub async fn read_metadata(&self) -> Result<Option<DatabaseMetadata>> {
        let entry = self.metadata_entry();
        let content = match entry.read().await {
            Ok(data) => data,
            Err(_) => return Ok(None),
        };

        Ok(parse_or_miss(
            &content,
            entry.path(),
            "Vulnerability metadata",
            "re-downloaded",
        ))
    }

    pub async fn write_metadata(&self, metadata: &DatabaseMetadata) -> Result<()> {
        let entry = self.metadata_entry();
        let content = serde_json::to_vec_pretty(metadata)?;
        entry.write(&content).await?;
        Ok(())
    }

    // Resolution Cache Methods

    /// Generate cache key for resolution caching
    pub fn generate_resolution_cache_key(
        &self,
        requirements_content: &str,
        resolver_type: &ResolverType,
        resolver_version: &str,
        python_version: &str,
        platform: &str,
        environment_markers: &HashMap<String, String>,
    ) -> String {
        let mut hasher = FxHasher::default();
        hasher.write(requirements_content.as_bytes());
        hasher.write(resolver_type.to_string().as_bytes());
        hasher.write(resolver_version.as_bytes());
        hasher.write(python_version.as_bytes());
        hasher.write(platform.as_bytes());

        let mut marker_items: Vec<_> = environment_markers.iter().collect();
        marker_items.sort_by_key(|(k, _)| *k);
        for (key, value) in marker_items {
            hasher.write(key.as_bytes());
            hasher.write(value.as_bytes());
        }

        let hash = hasher.finish();
        let content_hash = format!("{hash:x}");

        format!(
            "{}-py{}-{}-{}",
            resolver_type, python_version, platform, content_hash
        )
    }

    pub fn resolution_entry(&self, cache_key: &str) -> CacheEntry {
        self.cache.entry(
            CacheBucket::DependencyResolution,
            &format!("{cache_key}.{RESOLUTION_CACHE_FORMAT_VERSION}.resolution"),
        )
    }

    pub fn should_refresh_resolution(&self, cache_key: &str, ttl_hours: u64) -> Result<bool> {
        let entry = self.resolution_entry(cache_key);
        let ttl = Duration::from_secs(ttl_hours * 3600);

        match entry.freshness(ttl) {
            Ok(Freshness::Fresh) => Ok(false),
            _ => Ok(true), // Stale or doesn't exist
        }
    }

    pub async fn read_resolution_cache(
        &self,
        cache_key: &str,
    ) -> Result<Option<ResolutionCacheEntry>> {
        let entry = self.resolution_entry(cache_key);
        let content = match entry.read().await {
            Ok(data) => data,
            Err(_) => return Ok(None),
        };

        Ok(parse_or_miss(
            &content,
            entry.path(),
            "Resolution",
            "re-resolved",
        ))
    }

    pub async fn write_resolution_cache(
        &self,
        cache_key: &str,
        cache_entry: &ResolutionCacheEntry,
    ) -> Result<()> {
        let entry = self.resolution_entry(cache_key);
        let content = serde_json::to_vec_pretty(cache_entry)?;
        entry.write(&content).await?;
        Ok(())
    }

    pub async fn clear_resolution_cache_entry(&self, cache_key: &str) -> Result<()> {
        let entry = self.resolution_entry(cache_key);

        if let Err(error) = entry.delete().await {
            tracing::warn!("Failed to remove cache entry {:?}: {}", entry.path(), error);
            return Err(anyhow::anyhow!("Failed to remove cache entry: {}", error));
        }

        tracing::debug!("Cleared resolution cache entry: {:?}", entry.path());
        Ok(())
    }

    pub async fn clear_resolution_cache(&self, resolver_type: Option<ResolverType>) -> Result<()> {
        use fs_err as fs;

        let entry = self.cache.entry(CacheBucket::DependencyResolution, "");
        let cache_dir = entry
            .path()
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Invalid cache directory"))?;

        if !cache_dir.exists() {
            return Ok(()); // Nothing to clear
        }

        let entries = fs::read_dir(cache_dir)?;
        for entry in entries {
            let entry = entry?;
            let path = entry.path();

            if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                if file_name.ends_with(".resolution.cache") {
                    if let Some(ref rt) = resolver_type {
                        if !file_name.starts_with(&rt.to_string()) {
                            continue;
                        }
                    }

                    match fs::remove_file(&path) {
                        Ok(()) => {
                            tracing::debug!("Cleared resolution cache file: {:?}", path);
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                            tracing::debug!("Cache file already deleted: {:?}", path);
                        }
                        Err(error) => {
                            tracing::warn!("Failed to remove cache file {:?}: {}", path, error);
                        }
                    }
                }
            }
        }

        Ok(())
    }

    pub async fn get_resolution_cache_stats(&self) -> Result<ResolutionCacheStats> {
        use fs_err as fs;

        let entry = self.cache.entry(CacheBucket::DependencyResolution, "");
        let cache_dir = entry
            .path()
            .parent()
            .ok_or_else(|| anyhow::anyhow!("Invalid cache directory"))?;

        let mut stats = ResolutionCacheStats::default();

        if !cache_dir.exists() {
            return Ok(stats);
        }

        let entries = fs::read_dir(cache_dir)?;
        for entry in entries.flatten() {
            let path = entry.path();
            if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
                if file_name.ends_with(".resolution.cache") {
                    stats.total_entries += 1;
                    if let Ok(metadata) = fs::metadata(&path) {
                        stats.total_size_bytes += metadata.len();

                        // Count by resolver type
                        if file_name.starts_with("uv-") {
                            stats.uv_entries += 1;
                        } else if file_name.starts_with("pip-tools-") {
                            stats.pip_tools_entries += 1;
                        }
                    }
                }
            }
        }

        Ok(stats)
    }
}

/// Resolution cache statistics
#[derive(Debug, Default)]
pub struct ResolutionCacheStats {
    pub total_entries: usize,
    pub total_size_bytes: u64,
    pub uv_entries: usize,
    pub pip_tools_entries: usize,
}

fn normalize_package_name(name: &str) -> String {
    PackageName::from_str(name)
        .map(|n| n.to_string())
        .unwrap_or_else(|_| name.to_lowercase())
}

impl AuditCache {
    // Project Status Cache Methods (PEP 792)

    /// Get a cache entry for project status
    pub fn project_status_entry(&self, package_name: &str) -> CacheEntry {
        let normalized = normalize_package_name(package_name);
        self.cache.entry(
            CacheBucket::ProjectStatus,
            &format!("status-{}", normalized),
        )
    }

    /// Check if project status cache should be refreshed
    pub fn should_refresh_project_status(&self, package_name: &str, ttl_hours: u64) -> bool {
        let entry = self.project_status_entry(package_name);
        let ttl = std::time::Duration::from_secs(ttl_hours * 3600);

        !matches!(entry.freshness(ttl), Ok(Freshness::Fresh))
    }

    pub fn feedback_entry(&self) -> CacheEntry {
        self.cache
            .entry(CacheBucket::UserMessages, "last_feedback_shown")
    }

    pub async fn should_show_feedback(&self) -> bool {
        let entry = self.feedback_entry();
        let one_day = Duration::from_secs(24 * 3600);

        match entry.freshness(one_day) {
            Ok(Freshness::Fresh) => false, // Shown recently, don't show
            _ => true,                     // Stale or doesn't exist, show feedback
        }
    }

    pub async fn record_feedback_shown(&self) -> Result<()> {
        let entry = self.feedback_entry();
        let now = Utc::now();
        let timestamp = serde_json::to_vec(&now)?;
        entry.write(&timestamp).await?;
        Ok(())
    }

    pub fn update_check_entry(&self) -> CacheEntry {
        self.cache
            .entry(CacheBucket::UserMessages, "last_update_check")
    }

    pub async fn should_check_for_updates(&self) -> bool {
        let entry = self.update_check_entry();
        let one_day = Duration::from_secs(24 * 3600);

        match entry.freshness(one_day) {
            Ok(Freshness::Fresh) => false, // Checked recently, don't check
            _ => true,                     // Stale or doesn't exist, check for updates
        }
    }

    pub async fn record_update_check(&self) -> Result<()> {
        let entry = self.update_check_entry();
        let now = Utc::now();
        let timestamp = serde_json::to_vec(&now)?;
        entry.write(&timestamp).await?;
        Ok(())
    }

    // Remote Notifications Cache Methods

    /// Cache entry for remote notifications JSON
    pub fn notifications_cache_entry(&self) -> CacheEntry {
        self.cache
            .entry(CacheBucket::UserMessages, "remote-notifications")
    }

    /// Cache entry for tracking shown notification IDs
    pub fn shown_notifications_entry(&self) -> CacheEntry {
        self.cache
            .entry(CacheBucket::UserMessages, "shown-notifications")
    }

    /// Check if notifications cache should be refreshed (6 hour TTL)
    pub fn should_refresh_notifications(&self) -> bool {
        let entry = self.notifications_cache_entry();
        let six_hours = Duration::from_secs(6 * 3600);

        !matches!(entry.freshness(six_hours), Ok(Freshness::Fresh))
    }
}

impl Clone for AuditCache {
    fn clone(&self) -> Self {
        Self {
            cache: self.cache.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    // Indexing into fixtures/parsed results is the norm in tests; a panic on a
    // bad index is an acceptable test failure.
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::types::{ResolvedDependency, ResolverType};
    use std::collections::HashMap;
    use tempfile::tempdir;

    #[tokio::test]
    async fn test_resolution_cache_key_generation() {
        let temp_dir = tempdir().unwrap();
        let cache = AuditCache::new(temp_dir.path().to_path_buf());

        let requirements_content = "requests>=2.25.0\nclick==8.0.0";
        let resolver_type = ResolverType::Uv;
        let resolver_version = "0.4.29";
        let python_version = "3.12";
        let platform = "linux-x86_64";
        let environment_markers = HashMap::new();

        let key1 = cache.generate_resolution_cache_key(
            requirements_content,
            &resolver_type,
            resolver_version,
            python_version,
            platform,
            &environment_markers,
        );

        let key2 = cache.generate_resolution_cache_key(
            requirements_content,
            &resolver_type,
            resolver_version,
            python_version,
            platform,
            &environment_markers,
        );

        assert_eq!(key1, key2);
        assert!(key1.starts_with("uv-py3.12-linux-x86_64-"));

        let key3 = cache.generate_resolution_cache_key(
            "different-content",
            &resolver_type,
            resolver_version,
            python_version,
            platform,
            &environment_markers,
        );
        assert_ne!(key1, key3);
    }

    #[tokio::test]
    async fn test_resolution_cache_ignores_unversioned_entry() {
        let temp_dir = tempdir().unwrap();
        let cache = AuditCache::new(temp_dir.path().to_path_buf());

        let cache_key = "uv-py3.12-linux-x86_64-deadbeef";

        // A pre-versioning release wrote resolution files at "{key}.resolution.cache". Recreate
        // that old-format file directly and confirm the versioned reader never picks it up.
        let old_entry = cache.cache.entry(
            CacheBucket::DependencyResolution,
            &format!("{cache_key}.resolution"),
        );
        old_entry
            .write(b"{ legacy resolution payload that no longer deserializes }")
            .await
            .unwrap();
        assert!(old_entry.path().exists());

        assert!(cache
            .read_resolution_cache(cache_key)
            .await
            .unwrap()
            .is_none());
        assert!(cache.should_refresh_resolution(cache_key, 24).unwrap());
        assert_ne!(cache.resolution_entry(cache_key).path(), old_entry.path());
    }

    #[tokio::test]
    async fn test_corrupt_resolution_cache_is_a_miss_not_an_error() {
        let temp_dir = tempdir().unwrap();
        let cache = AuditCache::new(temp_dir.path().to_path_buf());

        let cache_key = "uv-py3.12-linux-x86_64-cafebabe";

        // Corrupt content at the CURRENT versioned path (unlike the unversioned-key test
        // above). A bad/old-format payload must surface as a cache miss so it gets
        // re-resolved, never as a raw serde error propagated to the user.
        let entry = cache.resolution_entry(cache_key);
        entry.write(b"{ not valid resolution json }").await.unwrap();
        assert!(entry.path().exists());

        assert!(cache
            .read_resolution_cache(cache_key)
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_database_entry_versioned_key_ignores_old_name() {
        let temp_dir = tempdir().unwrap();
        let cache = AuditCache::new(temp_dir.path().to_path_buf());

        // Releases <= 0.4.4 stored a raw ZIP under "pypa-database.cache"; v0.4.5 moved to
        // JSON under "pypa-v2". Both must stay invisible to the current "pypa-v5" entry
        // (bumped again when range parsing changed: issue #180, then one range per
        // introduced/fixed pair). Writing either old
        // file must not be read back through the current versioned key.
        let zip_entry = cache.database_entry("pypa");
        zip_entry.write(b"PK\x03\x04 old zip bytes").await.unwrap();
        let v2_entry = cache.database_entry("pypa-v2");
        v2_entry.write(b"{\"old\": \"json\"}").await.unwrap();
        assert!(zip_entry.path().exists());
        assert!(v2_entry.path().exists());

        let versioned_entry = cache.database_entry("pypa-v5");
        assert_ne!(versioned_entry.path(), zip_entry.path());
        assert_ne!(versioned_entry.path(), v2_entry.path());
        assert!(!versioned_entry.path().exists());
    }

    #[tokio::test]
    async fn test_resolution_cache_write_read() {
        let temp_dir = tempdir().unwrap();
        let cache = AuditCache::new(temp_dir.path().to_path_buf());

        let cache_key = "test-cache-key";
        let cache_entry = ResolutionCacheEntry {
            output: "requests==2.31.0".to_string(),
            resolver_type: ResolverType::Uv,
            resolver_version: "0.4.29".to_string(),
            python_version: "3.12".to_string(),
            dependencies: vec![ResolvedDependency {
                name: "requests".to_string(),
                version: "2.31.0".to_string(),
                is_direct: true,
                source_file: std::path::PathBuf::from("requirements.txt"),
                extras: vec![],
                markers: None,
            }],
        };

        cache
            .write_resolution_cache(cache_key, &cache_entry)
            .await
            .unwrap();

        let read_entry = cache
            .read_resolution_cache(cache_key)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(read_entry.output, cache_entry.output);
        assert_eq!(
            read_entry.resolver_type.to_string(),
            cache_entry.resolver_type.to_string()
        );
        assert_eq!(read_entry.resolver_version, cache_entry.resolver_version);
        assert_eq!(read_entry.python_version, cache_entry.python_version);
        assert_eq!(
            read_entry.dependencies.len(),
            cache_entry.dependencies.len()
        );
        assert_eq!(read_entry.dependencies[0].name, "requests");
    }

    #[tokio::test]
    async fn test_resolution_cache_freshness() {
        let temp_dir = tempdir().unwrap();
        let cache = AuditCache::new(temp_dir.path().to_path_buf());

        let cache_key = "test-freshness";

        assert!(cache.should_refresh_resolution(cache_key, 24).unwrap());

        let cache_entry = ResolutionCacheEntry {
            output: "".to_string(),
            resolver_type: ResolverType::Uv,
            resolver_version: "0.4.29".to_string(),
            python_version: "3.12".to_string(),
            dependencies: vec![],
        };

        cache
            .write_resolution_cache(cache_key, &cache_entry)
            .await
            .unwrap();

        assert!(!cache.should_refresh_resolution(cache_key, 24).unwrap());

        assert!(cache.should_refresh_resolution(cache_key, 0).unwrap());
    }

    #[tokio::test]
    async fn test_resolution_cache_clear() {
        let temp_dir = tempdir().unwrap();
        let cache = AuditCache::new(temp_dir.path().to_path_buf());

        let uv_entry = ResolutionCacheEntry {
            output: "uv-test-output".to_string(),
            resolver_type: ResolverType::Uv,
            resolver_version: "0.4.29".to_string(),
            python_version: "3.12".to_string(),
            dependencies: vec![],
        };

        let pip_tools_entry = ResolutionCacheEntry {
            output: "pip-tools-test-output".to_string(),
            resolver_type: ResolverType::PipTools,
            resolver_version: "7.4.1".to_string(),
            python_version: "3.12".to_string(),
            dependencies: vec![],
        };

        cache
            .write_resolution_cache("uv-test", &uv_entry)
            .await
            .unwrap();
        cache
            .write_resolution_cache("pip-tools-test", &pip_tools_entry)
            .await
            .unwrap();

        assert!(cache
            .read_resolution_cache("uv-test")
            .await
            .unwrap()
            .is_some());
        assert!(cache
            .read_resolution_cache("pip-tools-test")
            .await
            .unwrap()
            .is_some());

        cache
            .clear_resolution_cache(Some(ResolverType::Uv))
            .await
            .unwrap();

        assert!(cache
            .read_resolution_cache("uv-test")
            .await
            .unwrap()
            .is_none());
        assert!(cache
            .read_resolution_cache("pip-tools-test")
            .await
            .unwrap()
            .is_some());

        cache.clear_resolution_cache(None).await.unwrap();

        assert!(cache
            .read_resolution_cache("uv-test")
            .await
            .unwrap()
            .is_none());
        assert!(cache
            .read_resolution_cache("pip-tools-test")
            .await
            .unwrap()
            .is_none());
    }

    #[tokio::test]
    async fn test_resolution_cache_stats() {
        let temp_dir = tempdir().unwrap();
        let cache = AuditCache::new(temp_dir.path().to_path_buf());

        let stats = cache.get_resolution_cache_stats().await.unwrap();
        assert_eq!(stats.total_entries, 0);
        assert_eq!(stats.total_size_bytes, 0);
        assert_eq!(stats.uv_entries, 0);
        assert_eq!(stats.pip_tools_entries, 0);

        let uv_entry = ResolutionCacheEntry {
            output: "test-uv-output".to_string(),
            resolver_type: ResolverType::Uv,
            resolver_version: "0.4.29".to_string(),
            python_version: "3.12".to_string(),
            dependencies: vec![],
        };

        cache
            .write_resolution_cache("uv-py3.12-linux-x86_64-abc123", &uv_entry)
            .await
            .unwrap();

        let stats = cache.get_resolution_cache_stats().await.unwrap();
        assert_eq!(stats.total_entries, 1);
        assert!(stats.total_size_bytes > 0);
        assert_eq!(stats.uv_entries, 1);
        assert_eq!(stats.pip_tools_entries, 0);
    }

    #[test]
    fn test_normalize_package_name() {
        use super::normalize_package_name;

        // Case normalization
        assert_eq!(normalize_package_name("Django"), "django");
        assert_eq!(normalize_package_name("DJANGO"), "django");

        // Separator normalization (underscore -> hyphen)
        assert_eq!(normalize_package_name("my_package"), "my-package");

        // Separator normalization (dot -> hyphen)
        assert_eq!(normalize_package_name("my.package"), "my-package");

        // Combined: case + separator
        assert_eq!(normalize_package_name("My-Package"), "my-package");
        assert_eq!(normalize_package_name("My_Package"), "my-package");
        assert_eq!(normalize_package_name("My.Package"), "my-package");

        // Multiple separators
        assert_eq!(
            normalize_package_name("some_complex.package-name"),
            "some-complex-package-name"
        );

        // Already normalized
        assert_eq!(normalize_package_name("requests"), "requests");
        assert_eq!(normalize_package_name("my-package"), "my-package");
    }
}
