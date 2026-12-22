// SPDX-License-Identifier: MIT

//! Configuration file support for PySentry
//!
//! This module provides TOML-based configuration file support for PySentry,
//! allowing users to define default settings, ignore rules, and project-specific
//! configurations in `.pysentry.toml` files or `pyproject.toml` `[tool.pysentry]` sections.

use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use tracing::warn;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_version")]
    pub version: u32,

    #[serde(default)]
    pub defaults: DefaultConfig,

    #[serde(default)]
    pub sources: SourcesConfig,

    #[serde(default)]
    pub resolver: ResolverConfig,

    #[serde(default)]
    pub cache: CacheConfig,

    #[serde(default)]
    pub ignore: IgnoreConfig,

    #[serde(default)]
    pub http: HttpConfig,

    /// PEP 792 project status markers configuration
    #[serde(default)]
    pub maintenance: MaintenanceConfig,

    /// Remote notifications configuration
    #[serde(default)]
    pub notifications: NotificationsConfig,

    #[serde(default)]
    pub output: OutputConfig,

    /// Per-group fail thresholds, keyed by dependency-group name (`[groups.<name>]`).
    /// Consumed by the policy engine (strictest-wins).
    #[serde(default)]
    pub groups: BTreeMap<String, GroupPolicy>,
}

/// Per-group policy overriding the global `fail_on` threshold for packages
/// reachable from that dependency group.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GroupPolicy {
    pub fail_on: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DefaultConfig {
    #[serde(default = "default_format")]
    pub format: String,

    #[serde(default = "default_fail_on")]
    pub fail_on: String,

    /// Fail on findings whose severity is unknown. Default `true`. `false` still reports
    /// them; it only takes them out of the exit condition. Malware fails anyway.
    #[serde(default = "default_fail_on_unknown")]
    pub fail_on_unknown: bool,

    #[serde(default = "default_scope")]
    pub scope: String,

    #[serde(default)]
    pub direct_only: bool,

    #[serde(default)]
    pub detailed: bool,

    #[serde(default)]
    pub compact: bool,

    #[serde(default = "default_display")]
    pub display: String,

    #[serde(default)]
    pub include_withdrawn: bool,

    #[serde(default)]
    pub no_ci_detect: bool,

    #[serde(default)]
    pub groups: Vec<String>,

    #[serde(default)]
    pub include_scripts: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SourcesConfig {
    #[serde(default = "default_sources")]
    pub enabled: Vec<String>,

    /// Override the OSV API base URL (custom/self-hosted OSV-compatible endpoint).
    #[serde(default)]
    pub service_url: Option<String>,

    /// Fail (exit 2) if any vulnerability source fails to fetch. Default `true`
    /// (fail-closed). `false` continues with the sources that succeeded.
    #[serde(default = "default_fail_on_partial")]
    pub fail_on_partial: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolverConfig {
    #[serde(default = "default_resolver_type", rename = "type")]
    pub resolver_type: String,

    #[serde(default)]
    pub no_resolver: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CacheConfig {
    #[serde(default = "default_cache_enabled")]
    pub enabled: bool,

    pub directory: Option<String>,

    #[serde(default = "default_resolution_ttl")]
    pub resolution_ttl: u64,

    #[serde(default = "default_vulnerability_ttl")]
    pub vulnerability_ttl: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct IgnoreConfig {
    #[serde(default)]
    pub ids: Vec<String>,

    #[serde(default)]
    pub while_no_fix: Vec<String>,

    /// Package names to suppress entirely (all versions). PEP 503 normalized at
    /// the comparison site, never compared as raw strings.
    #[serde(default)]
    pub packages: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpConfig {
    #[serde(default = "default_http_timeout")]
    pub timeout: u64,

    #[serde(default = "default_http_connect_timeout")]
    pub connect_timeout: u64,

    #[serde(default = "default_http_max_retries")]
    pub max_retries: u32,

    #[serde(default = "default_http_retry_initial_backoff")]
    pub retry_initial_backoff: u64,

    #[serde(default = "default_http_retry_max_backoff")]
    pub retry_max_backoff: u64,

    #[serde(default = "default_http_show_progress")]
    pub show_progress: bool,

    // ponytail: transport only for the OSV custom endpoint, NOT a config home.
    // The home is [sources].service_url; main/python push the merged value here.
    #[serde(skip)]
    pub service_url: Option<String>,
}

/// PEP 792 Project Status Markers configuration
///
/// Controls how PySentry handles packages with non-active status markers:
/// - `archived`: Package no longer maintained, won't receive security updates
/// - `deprecated`: Package obsolete, possibly superseded by another
/// - `quarantined`: Package identified as malware or compromised
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MaintenanceConfig {
    /// Enable PEP 792 project status checks (default: true)
    #[serde(default = "default_maintenance_enabled")]
    pub enabled: bool,

    /// Fail on archived packages (default: false)
    #[serde(default = "default_maintenance_forbid_archived")]
    pub forbid_archived: bool,

    /// Fail on deprecated packages (default: false)
    #[serde(default = "default_maintenance_forbid_deprecated")]
    pub forbid_deprecated: bool,

    /// Fail on quarantined packages (default: false)
    #[serde(default = "default_maintenance_forbid_quarantined")]
    pub forbid_quarantined: bool,

    /// Fail on any unmaintained packages - enables archived, deprecated, quarantined (default: false)
    #[serde(default = "default_maintenance_forbid_unmaintained")]
    pub forbid_unmaintained: bool,

    /// Only check direct dependencies (default: false)
    #[serde(default = "default_maintenance_check_direct_only")]
    pub check_direct_only: bool,

    /// Cache TTL in hours (default: 1)
    #[serde(default = "default_maintenance_cache_ttl")]
    pub cache_ttl: u64,
}

/// Remote notifications configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NotificationsConfig {
    /// Enable remote notifications (default: true)
    #[serde(default = "default_notifications_enabled")]
    pub enabled: bool,
}

impl Default for NotificationsConfig {
    fn default() -> Self {
        Self {
            enabled: default_notifications_enabled(),
        }
    }
}

fn default_notifications_enabled() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct OutputConfig {
    #[serde(default)]
    pub quiet: bool,
}

/// Tracks where the configuration was loaded from
#[derive(Debug, Clone, PartialEq, Default)]
pub enum ConfigSource {
    /// Configuration from .pysentry.toml file
    PySentryToml,
    /// Configuration from pyproject.toml [tool.pysentry] section
    PyProjectToml,
    /// Configuration from user config (~/.config/pysentry/config.toml)
    UserConfig,
    /// Configuration from system config (/etc/pysentry/config.toml)
    #[cfg(unix)]
    SystemConfig,
    /// Configuration from PYSENTRY_CONFIG environment variable
    EnvironmentVariable,
    /// No configuration file found, using built-in defaults
    #[default]
    BuiltInDefaults,
}

/// Wrapper struct for parsing pyproject.toml [tool.pysentry] section
#[derive(Debug, Deserialize)]
struct PyProjectToml {
    tool: Option<ToolSection>,
}

/// Tool section within pyproject.toml
#[derive(Debug, Deserialize)]
struct ToolSection {
    pysentry: Option<Config>,
}

pub struct ConfigLoader {
    pub config_path: Option<PathBuf>,

    pub config_source: ConfigSource,

    pub config: Config,
}

impl Default for ConfigLoader {
    fn default() -> Self {
        Self::new()
    }
}

impl ConfigLoader {
    pub fn new() -> Self {
        Self {
            config_path: None,
            config_source: ConfigSource::BuiltInDefaults,
            config: Config::default(),
        }
    }

    pub fn load() -> Result<Self> {
        Self::load_with_options(false)
    }

    pub fn load_with_options(disable_config: bool) -> Result<Self> {
        let mut loader = Self::new();

        if disable_config || std::env::var("PYSENTRY_NO_CONFIG").is_ok() {
            return Ok(loader);
        }

        // Handle PYSENTRY_CONFIG environment variable
        if let Ok(env_config_path) = std::env::var("PYSENTRY_CONFIG") {
            let config_path = PathBuf::from(&env_config_path);
            if config_path.exists() {
                // Detect if it's a pyproject.toml based on filename
                let is_pyproject = config_path
                    .file_name()
                    .is_some_and(|n| n == "pyproject.toml");

                let source = if is_pyproject {
                    ConfigSource::PyProjectToml
                } else {
                    ConfigSource::EnvironmentVariable
                };

                loader.config =
                    Self::load_config_for_source(&config_path, &source).with_context(|| {
                        format!(
                            "Failed to load config from environment variable PYSENTRY_CONFIG: {}",
                            config_path.display()
                        )
                    })?;
                loader.config_path = Some(config_path);
                loader.config_source = source;
                return Ok(loader);
            } else {
                anyhow::bail!(
                    "Config file specified in PYSENTRY_CONFIG does not exist: {}",
                    config_path.display()
                );
            }
        }

        // Discover config file from hierarchy (with cached config for pyproject.toml)
        if let Some((config_path, source, cached_config)) = Self::discover_config_file_with_cache()?
        {
            // Use cached config if available (avoids double-parsing pyproject.toml)
            loader.config = match cached_config {
                Some(config) => config,
                None => Self::load_config_for_source(&config_path, &source).with_context(|| {
                    format!("Failed to load config from {}", config_path.display())
                })?,
            };
            loader.config_path = Some(config_path);
            loader.config_source = source;
        }

        Ok(loader)
    }

    pub fn load_from_file<P: AsRef<Path>>(path: P) -> Result<Self> {
        let config_path = path.as_ref().to_path_buf();

        // Detect source type based on filename
        let is_pyproject = config_path
            .file_name()
            .is_some_and(|n| n == "pyproject.toml");

        let source = if is_pyproject {
            ConfigSource::PyProjectToml
        } else {
            ConfigSource::PySentryToml
        };

        let config = Self::load_config_for_source(&config_path, &source)
            .with_context(|| format!("Failed to load config from {}", config_path.display()))?;

        Ok(Self {
            config_path: Some(config_path),
            config_source: source,
            config,
        })
    }

    /// Discover configuration file from the hierarchy.
    ///
    /// Search order:
    /// 1. Directory walk (current to .git or root):
    ///    - `.pysentry.toml` (highest priority in directory)
    ///    - `pyproject.toml [tool.pysentry]` (lower priority, graceful fallback on error)
    /// 2. User config: `~/.config/pysentry/config.toml`
    /// 3. System config: `/etc/pysentry/config.toml` (Unix only)
    ///
    /// Returns the path, source type, and optionally the pre-parsed config (for pyproject.toml).
    fn discover_config_file_with_cache() -> Result<Option<(PathBuf, ConfigSource, Option<Config>)>>
    {
        let current_dir = std::env::current_dir().ok();
        Self::discover_config_file_with_cache_in(current_dir.as_deref())
    }

    /// Walk from `start_dir` instead of the process CWD - lets tests avoid
    /// mutating global CWD, which races under parallel `cargo test`.
    fn discover_config_file_with_cache_in(
        start_dir: Option<&Path>,
    ) -> Result<Option<(PathBuf, ConfigSource, Option<Config>)>> {
        if let Some(mut dir) = start_dir {
            loop {
                // Check .pysentry.toml first (highest priority)
                let pysentry_toml = dir.join(".pysentry.toml");
                if pysentry_toml.exists() {
                    return Ok(Some((pysentry_toml, ConfigSource::PySentryToml, None)));
                }

                // Check pyproject.toml second (with graceful fallback)
                let pyproject_toml = dir.join("pyproject.toml");
                if pyproject_toml.exists() {
                    match Self::try_load_from_pyproject(&pyproject_toml) {
                        Ok(Some(config)) => {
                            // Valid [tool.pysentry] section found - cache the parsed config
                            return Ok(Some((
                                pyproject_toml,
                                ConfigSource::PyProjectToml,
                                Some(config),
                            )));
                        }
                        Ok(None) => {
                            // No [tool.pysentry] section, continue searching
                        }
                        Err(e) => {
                            // Invalid config in [tool.pysentry], warn and continue
                            warn!(
                                "Invalid [tool.pysentry] in {}: {}. Falling back to next configuration source.",
                                pyproject_toml.display(),
                                e
                            );
                        }
                    }
                }

                if dir.join(".git").exists() || dir.parent().is_none() {
                    break;
                }

                // invariant: the `dir.parent().is_none()` check above breaks the loop
                // before we reach here, so parent() is always Some at this point.
                #[allow(clippy::unwrap_used)]
                let parent = dir.parent().unwrap();
                dir = parent;
            }
        }

        // Check user config
        if let Some(config_dir) = dirs::config_dir() {
            let user_config = config_dir.join("pysentry").join("config.toml");
            if user_config.exists() {
                return Ok(Some((user_config, ConfigSource::UserConfig, None)));
            }
        }

        // Check system config (Unix only)
        #[cfg(unix)]
        {
            let system_config = PathBuf::from("/etc/pysentry/config.toml");
            if system_config.exists() {
                return Ok(Some((system_config, ConfigSource::SystemConfig, None)));
            }
        }

        Ok(None)
    }

    /// Discover configuration file from the hierarchy (public API).
    pub fn discover_config_file() -> Result<Option<(PathBuf, ConfigSource)>> {
        Self::discover_config_file_with_cache()
            .map(|opt| opt.map(|(path, source, _)| (path, source)))
    }

    /// Test-only base-dir variant of `discover_config_file`. Still falls through
    /// to user/system config if `base` has none; callers create one under `base`.
    #[cfg(test)]
    fn discover_config_file_in(base: &Path) -> Result<Option<(PathBuf, ConfigSource)>> {
        Self::discover_config_file_with_cache_in(Some(base))
            .map(|opt| opt.map(|(path, source, _)| (path, source)))
    }

    /// Load configuration from a file, dispatching to the appropriate loader based on source type.
    fn load_config_for_source<P: AsRef<Path>>(path: P, source: &ConfigSource) -> Result<Config> {
        match source {
            ConfigSource::PyProjectToml => Self::load_from_pyproject(&path),
            _ => Self::load_config_file(&path),
        }
    }

    /// Load configuration from a .pysentry.toml or config.toml file.
    fn load_config_file<P: AsRef<Path>>(path: P) -> Result<Config> {
        let content = fs_err::read_to_string(&path)
            .with_context(|| format!("Failed to read config file: {}", path.as_ref().display()))?;

        let config: Config = toml::from_str(&content).with_context(|| {
            format!(
                "Failed to parse TOML config file: {}",
                path.as_ref().display()
            )
        })?;

        config.validate()?;

        Ok(config)
    }

    /// Load configuration from pyproject.toml [tool.pysentry] section.
    fn load_from_pyproject<P: AsRef<Path>>(path: P) -> Result<Config> {
        Self::try_load_from_pyproject(&path)?.ok_or_else(|| {
            anyhow::anyhow!(
                "No [tool.pysentry] section found in {}",
                path.as_ref().display()
            )
        })
    }

    /// Try to load configuration from pyproject.toml [tool.pysentry] section.
    ///
    /// Returns:
    /// - `Ok(Some(config))` if [tool.pysentry] exists and is valid
    /// - `Ok(None)` if [tool.pysentry] section doesn't exist
    /// - `Err(...)` if [tool.pysentry] exists but has invalid configuration
    fn try_load_from_pyproject<P: AsRef<Path>>(path: P) -> Result<Option<Config>> {
        let content = fs_err::read_to_string(&path)
            .with_context(|| format!("Failed to read {}", path.as_ref().display()))?;

        // Quick check before full parsing — matches both bare [tool.pysentry] and
        // sub-table-only patterns like [tool.pysentry.defaults]
        if !content.contains("[tool.pysentry]") && !content.contains("[tool.pysentry.") {
            return Ok(None);
        }

        // Parse pyproject.toml
        let pyproject: PyProjectToml = toml::from_str(&content).with_context(|| {
            format!(
                "Failed to parse pyproject.toml: {}",
                path.as_ref().display()
            )
        })?;

        // Extract [tool.pysentry] section
        let config = match pyproject.tool.and_then(|t| t.pysentry) {
            Some(config) => config,
            None => return Ok(None),
        };

        // Validate the configuration
        config.validate().with_context(|| {
            format!(
                "Invalid configuration in [tool.pysentry] section of {}",
                path.as_ref().display()
            )
        })?;

        Ok(Some(config))
    }

    pub fn config_path_display(&self) -> String {
        match &self.config_path {
            Some(path) => {
                let suffix = match self.config_source {
                    ConfigSource::PyProjectToml => " [tool.pysentry]",
                    _ => "",
                };
                format!("{}{}", path.display(), suffix)
            }
            None => "<built-in defaults>".to_string(),
        }
    }
}

impl Config {
    pub fn validate(&self) -> Result<()> {
        if self.version == 0 {
            anyhow::bail!("Configuration version cannot be 0. Please set version = 1.");
        }
        if self.version > 1 {
            anyhow::bail!("Unsupported configuration version: {}. This version of PySentry supports version 1.", self.version);
        }

        match self.defaults.format.as_str() {
            "human" | "json" | "sarif" | "markdown" => {}
            _ => anyhow::bail!(
                "Invalid format '{}'. Valid formats: human, json, sarif, markdown",
                self.defaults.format
            ),
        }

        self.validate_level(&self.defaults.fail_on, "defaults.fail_on")?;

        // Group config keys are raw TOML strings, but attribution (graph.rs) tags
        // packages with PEP 735-normalized group names. Reject two keys that
        // normalize to the same name — otherwise one silently shadows the other in
        // the policy lookup. Mirrors list_group_names' ambiguity rejection.
        let mut seen_groups: BTreeMap<String, String> = BTreeMap::new();
        for (name, policy) in &self.groups {
            self.validate_level(&policy.fail_on, &format!("groups.{name}.fail_on"))?;
            let normalized = crate::parsers::manifest_reader::normalize_group_name(name);
            if let Some(existing) = seen_groups.insert(normalized.clone(), name.clone()) {
                anyhow::bail!(
                    "ambiguous group policy: [groups.{existing}] and [groups.{name}] normalize to the same name '{normalized}'"
                );
            }
        }

        if self.defaults.compact && self.defaults.detailed {
            anyhow::bail!(
                "Cannot set both 'compact' and 'detailed' to true. These options are mutually exclusive."
            );
        }

        // Validate ignore.packages entries up-front so a malformed name fails loudly at
        // load rather than silently matching nothing and reading as a no-op warning later.
        for package in &self.ignore.packages {
            crate::types::PackageName::from_str(package).map_err(|e| {
                anyhow::anyhow!("Invalid package name '{package}' in ignore.packages: {e}")
            })?;
        }

        match self.defaults.display.as_str() {
            "text" | "table" => {}
            _ => anyhow::bail!(
                "Invalid display mode '{}'. Valid modes: text, table",
                self.defaults.display
            ),
        }

        match self.defaults.scope.as_str() {
            "main" | "all" => {}
            _ => anyhow::bail!(
                "Invalid scope '{}'. Valid scopes: main, all",
                self.defaults.scope
            ),
        }

        if self.sources.enabled.is_empty() {
            anyhow::bail!(
                "At least one vulnerability source must be enabled. Valid sources: pypa, pypi, osv"
            );
        }

        for source in &self.sources.enabled {
            match source.as_str() {
                "pypa" | "pypi" | "osv" => {}
                _ => anyhow::bail!(
                    "Invalid vulnerability source '{}'. Valid sources: pypa, pypi, osv",
                    source
                ),
            }
        }

        match self.resolver.resolver_type.as_str() {
            "uv" | "pip-tools" => {}
            _ => anyhow::bail!(
                "Invalid resolver type '{}'. Valid types: uv, pip-tools",
                self.resolver.resolver_type
            ),
        }

        if self.cache.resolution_ttl == 0 {
            anyhow::bail!("Resolution cache TTL must be greater than 0 hours");
        }
        if self.cache.vulnerability_ttl == 0 {
            anyhow::bail!("Vulnerability cache TTL must be greater than 0 hours");
        }

        if self.http.timeout == 0 {
            anyhow::bail!("HTTP timeout must be greater than 0 seconds");
        }
        if self.http.connect_timeout == 0 {
            anyhow::bail!("HTTP connect timeout must be greater than 0 seconds");
        }
        if self.http.retry_initial_backoff == 0 {
            anyhow::bail!("HTTP retry initial backoff must be greater than 0 seconds");
        }
        if self.http.retry_max_backoff < self.http.retry_initial_backoff {
            anyhow::bail!(
                "HTTP retry max backoff ({}) must be greater than or equal to initial backoff ({})",
                self.http.retry_max_backoff,
                self.http.retry_initial_backoff
            );
        }

        Ok(())
    }

    fn validate_level(&self, level: &str, field_name: &str) -> Result<()> {
        match level {
            "low" | "medium" | "high" | "critical" => Ok(()),
            _ => anyhow::bail!(
                "Invalid level '{}' in {}. Valid levels: low, medium, high, critical",
                level,
                field_name
            ),
        }
    }

    pub fn generate_default_toml() -> String {
        let config = Config::default();
        toml::to_string_pretty(&config)
            .unwrap_or_else(|_| "# Failed to generate default configuration".to_string())
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            version: default_version(),
            defaults: DefaultConfig::default(),
            sources: SourcesConfig::default(),
            resolver: ResolverConfig::default(),
            cache: CacheConfig::default(),
            ignore: IgnoreConfig::default(),
            http: HttpConfig::default(),
            maintenance: MaintenanceConfig::default(),
            notifications: NotificationsConfig::default(),
            output: OutputConfig::default(),
            groups: BTreeMap::new(),
        }
    }
}

impl Default for DefaultConfig {
    fn default() -> Self {
        Self {
            format: default_format(),
            fail_on: default_fail_on(),
            fail_on_unknown: default_fail_on_unknown(),
            scope: default_scope(),
            direct_only: false,
            detailed: false,
            compact: false,
            display: default_display(),
            include_withdrawn: false,
            no_ci_detect: false,
            groups: Vec::new(),
            include_scripts: false,
        }
    }
}

impl Default for SourcesConfig {
    fn default() -> Self {
        Self {
            enabled: default_sources(),
            service_url: None,
            fail_on_partial: default_fail_on_partial(),
        }
    }
}

impl Default for ResolverConfig {
    fn default() -> Self {
        Self {
            resolver_type: default_resolver_type(),
            no_resolver: false,
        }
    }
}

impl Default for CacheConfig {
    fn default() -> Self {
        Self {
            enabled: default_cache_enabled(),
            directory: None,
            resolution_ttl: default_resolution_ttl(),
            vulnerability_ttl: default_vulnerability_ttl(),
        }
    }
}

impl Default for HttpConfig {
    fn default() -> Self {
        Self {
            timeout: default_http_timeout(),
            connect_timeout: default_http_connect_timeout(),
            max_retries: default_http_max_retries(),
            retry_initial_backoff: default_http_retry_initial_backoff(),
            retry_max_backoff: default_http_retry_max_backoff(),
            show_progress: default_http_show_progress(),
            service_url: None,
        }
    }
}

impl Default for MaintenanceConfig {
    fn default() -> Self {
        Self {
            enabled: default_maintenance_enabled(),
            forbid_archived: default_maintenance_forbid_archived(),
            forbid_deprecated: default_maintenance_forbid_deprecated(),
            forbid_quarantined: default_maintenance_forbid_quarantined(),
            forbid_unmaintained: default_maintenance_forbid_unmaintained(),
            check_direct_only: default_maintenance_check_direct_only(),
            cache_ttl: default_maintenance_cache_ttl(),
        }
    }
}

fn default_version() -> u32 {
    1
}
fn default_format() -> String {
    "human".to_string()
}
fn default_fail_on() -> String {
    "medium".to_string()
}
fn default_fail_on_unknown() -> bool {
    true
}
fn default_scope() -> String {
    "all".to_string()
}
fn default_display() -> String {
    "table".to_string()
}
fn default_fail_on_partial() -> bool {
    true
}
fn default_sources() -> Vec<String> {
    vec!["pypa".to_string(), "pypi".to_string(), "osv".to_string()]
}
fn default_resolver_type() -> String {
    "uv".to_string()
}
fn default_cache_enabled() -> bool {
    true
}
fn default_resolution_ttl() -> u64 {
    24
}
fn default_vulnerability_ttl() -> u64 {
    48
}
fn default_http_timeout() -> u64 {
    120
}
fn default_http_connect_timeout() -> u64 {
    30
}
fn default_http_max_retries() -> u32 {
    3
}
fn default_http_retry_initial_backoff() -> u64 {
    1
}
fn default_http_retry_max_backoff() -> u64 {
    60
}
fn default_http_show_progress() -> bool {
    false
}

// Maintenance config defaults (PEP 792)
fn default_maintenance_enabled() -> bool {
    true
}
fn default_maintenance_forbid_archived() -> bool {
    false
}
fn default_maintenance_forbid_deprecated() -> bool {
    false
}
fn default_maintenance_forbid_quarantined() -> bool {
    true
}
fn default_maintenance_forbid_unmaintained() -> bool {
    false
}
fn default_maintenance_check_direct_only() -> bool {
    false
}
fn default_maintenance_cache_ttl() -> u64 {
    1 // 1 hour
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use tempfile::TempDir;

    #[test]
    fn test_config_load_from_file() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join(".pysentry.toml");

        let config_content = r#"
version = 1

[defaults]
format = "markdown"
fail_on = "low"

[sources]
enabled = ["pypa", "pypi", "osv"]

[cache]
enabled = false
"#;

        fs::write(&config_path, config_content).unwrap();

        let loader = ConfigLoader::load_from_file(&config_path).unwrap();

        assert_eq!(loader.config.defaults.format, "markdown");
        assert_eq!(loader.config.defaults.fail_on, "low");
        assert_eq!(loader.config.sources.enabled, vec!["pypa", "pypi", "osv"]);
        assert!(!loader.config.cache.enabled);
        assert!(loader.config_path.is_some());
    }

    #[test]
    fn test_config_default_values() {
        let config = Config::default();

        assert_eq!(config.version, 1);
        assert_eq!(config.defaults.format, "human");
        assert_eq!(config.defaults.fail_on, "medium");
        assert_eq!(config.sources.enabled, vec!["pypa", "pypi", "osv"]);
        assert!(config.cache.enabled);
    }

    #[test]
    fn test_config_validation() {
        let mut config = Config::default();

        // Valid config should pass
        assert!(config.validate().is_ok());

        // Invalid format
        config.defaults.format = "invalid".to_string();
        assert!(config.validate().is_err());
        config.defaults.format = "human".to_string();

        // Invalid source
        config.sources.enabled = vec!["invalid".to_string()];
        assert!(config.validate().is_err());
        config.sources.enabled = vec!["pypa".to_string()];

        // Empty sources
        config.sources.enabled = vec![];
        assert!(config.validate().is_err());
        config.sources.enabled = vec!["pypa".to_string()];

        // Mutual exclusion: compact + detailed
        config.defaults.compact = true;
        config.defaults.detailed = true;
        assert!(config.validate().is_err());
        config.defaults.compact = false;
        config.defaults.detailed = false;
    }

    #[test]
    fn test_config_loader_with_no_config() {
        // Test that loader works even when no config file exists
        let loader = ConfigLoader::load_with_options(true).unwrap();
        assert!(loader.config_path.is_none());
        assert_eq!(loader.config.defaults.format, "human");
        assert_eq!(loader.config_source, ConfigSource::BuiltInDefaults);
    }

    #[test]
    fn test_load_config_from_pyproject_toml() {
        let temp_dir = TempDir::new().unwrap();
        let pyproject_path = temp_dir.path().join("pyproject.toml");

        let content = r#"
[project]
name = "test-project"

[tool.pysentry]
version = 1

[tool.pysentry.defaults]
format = "json"

[tool.pysentry.sources]
enabled = ["pypa", "osv"]
"#;

        fs::write(&pyproject_path, content).unwrap();

        let loader = ConfigLoader::load_from_file(&pyproject_path).unwrap();

        assert_eq!(loader.config.defaults.format, "json");
        assert_eq!(loader.config.sources.enabled, vec!["pypa", "osv"]);
        assert_eq!(loader.config_source, ConfigSource::PyProjectToml);
    }

    #[test]
    fn test_pyproject_without_tool_pysentry_section() {
        let temp_dir = TempDir::new().unwrap();
        let pyproject_path = temp_dir.path().join("pyproject.toml");

        let content = r#"
[project]
name = "test-project"

[tool.black]
line-length = 100
"#;

        fs::write(&pyproject_path, content).unwrap();

        let result = ConfigLoader::try_load_from_pyproject(&pyproject_path).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_invalid_config_in_pyproject_toml() {
        let temp_dir = TempDir::new().unwrap();
        let pyproject_path = temp_dir.path().join("pyproject.toml");

        let content = r#"
[tool.pysentry]
version = 1

[tool.pysentry.defaults]
format = "invalid_format"
"#;

        fs::write(&pyproject_path, content).unwrap();

        let result = ConfigLoader::try_load_from_pyproject(&pyproject_path);
        assert!(result.is_err());
        let err = format!("{:?}", result.unwrap_err());
        assert!(
            err.contains("Invalid format") || err.contains("invalid_format"),
            "Error message should contain format validation error: {}",
            err
        );
    }

    #[test]
    fn test_pyproject_toml_partial_config_uses_defaults() {
        let temp_dir = TempDir::new().unwrap();
        let pyproject_path = temp_dir.path().join("pyproject.toml");

        // Only specify format, rest should use defaults
        let content = r#"
[tool.pysentry]
version = 1

[tool.pysentry.defaults]
format = "json"
"#;

        fs::write(&pyproject_path, content).unwrap();

        let loader = ConfigLoader::load_from_file(&pyproject_path).unwrap();

        assert_eq!(loader.config.defaults.format, "json");
        // These should be defaults
        assert_eq!(loader.config.defaults.fail_on, "medium");
        assert_eq!(loader.config.sources.enabled, vec!["pypa", "pypi", "osv"]);
    }

    #[test]
    fn test_config_path_display_shows_tool_section() {
        let loader = ConfigLoader {
            config_path: Some(PathBuf::from("/path/to/pyproject.toml")),
            config_source: ConfigSource::PyProjectToml,
            config: Config::default(),
        };

        assert_eq!(
            loader.config_path_display(),
            "/path/to/pyproject.toml [tool.pysentry]"
        );
    }

    #[test]
    fn test_config_path_display_pysentry_toml() {
        let loader = ConfigLoader {
            config_path: Some(PathBuf::from("/path/to/.pysentry.toml")),
            config_source: ConfigSource::PySentryToml,
            config: Config::default(),
        };

        assert_eq!(loader.config_path_display(), "/path/to/.pysentry.toml");
    }

    #[test]
    fn test_config_source_default() {
        let loader = ConfigLoader::new();
        assert_eq!(loader.config_source, ConfigSource::BuiltInDefaults);
    }

    #[test]
    fn test_pysentry_toml_sets_correct_source() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join(".pysentry.toml");

        let config_content = r#"
version = 1

[defaults]
format = "markdown"
"#;

        fs::write(&config_path, config_content).unwrap();

        let loader = ConfigLoader::load_from_file(&config_path).unwrap();
        assert_eq!(loader.config_source, ConfigSource::PySentryToml);
    }

    #[test]
    fn test_pyproject_full_config() {
        let temp_dir = TempDir::new().unwrap();
        let pyproject_path = temp_dir.path().join("pyproject.toml");

        let content = r#"
[build-system]
requires = ["setuptools"]
build-backend = "setuptools.build_meta"

[project]
name = "test-project"
version = "1.0.0"

[tool.pysentry]
version = 1

[tool.pysentry.defaults]
format = "sarif"
fail_on = "high"
scope = "main"
direct_only = true
detailed = true

[tool.pysentry.sources]
enabled = ["pypa"]

[tool.pysentry.resolver]
type = "pip-tools"

[tool.pysentry.cache]
enabled = false
resolution_ttl = 48
vulnerability_ttl = 72

[tool.pysentry.ignore]
ids = ["PYSEC-2024-123"]
while_no_fix = ["GHSA-abc123"]
"#;

        fs::write(&pyproject_path, content).unwrap();

        let loader = ConfigLoader::load_from_file(&pyproject_path).unwrap();

        assert_eq!(loader.config.defaults.format, "sarif");
        assert_eq!(loader.config.defaults.fail_on, "high");
        assert_eq!(loader.config.defaults.scope, "main");
        assert!(loader.config.defaults.direct_only);
        assert!(loader.config.defaults.detailed);
        assert_eq!(loader.config.sources.enabled, vec!["pypa"]);
        assert_eq!(loader.config.resolver.resolver_type, "pip-tools");
        assert!(!loader.config.cache.enabled);
        assert_eq!(loader.config.cache.resolution_ttl, 48);
        assert_eq!(loader.config.cache.vulnerability_ttl, 72);
        assert_eq!(loader.config.ignore.ids, vec!["PYSEC-2024-123"]);
        assert_eq!(loader.config.ignore.while_no_fix, vec!["GHSA-abc123"]);
    }

    #[test]
    fn test_pysentry_toml_takes_priority_over_pyproject() {
        let temp_dir = TempDir::new().unwrap();

        // Create .pysentry.toml with format = "json"
        fs::write(
            temp_dir.path().join(".pysentry.toml"),
            r#"
version = 1
[defaults]
format = "json"
"#,
        )
        .unwrap();

        // Create pyproject.toml with format = "sarif"
        fs::write(
            temp_dir.path().join("pyproject.toml"),
            r#"
[tool.pysentry]
version = 1
[tool.pysentry.defaults]
format = "sarif"
"#,
        )
        .unwrap();

        let result = ConfigLoader::discover_config_file_in(temp_dir.path());

        // Verify .pysentry.toml is chosen (format = "json")
        let (path, source) = result.unwrap().unwrap();
        assert_eq!(source, ConfigSource::PySentryToml);
        assert!(path.ends_with(".pysentry.toml"));
    }

    #[test]
    fn test_env_var_with_pyproject_toml() {
        let temp_dir = TempDir::new().unwrap();
        let pyproject_path = temp_dir.path().join("pyproject.toml");

        let content = r#"
[project]
name = "test-project"

[tool.pysentry]
version = 1

[tool.pysentry.defaults]
format = "markdown"
"#;

        fs::write(&pyproject_path, content).unwrap();

        // Set environment variable to point to pyproject.toml
        std::env::set_var("PYSENTRY_CONFIG", pyproject_path.to_str().unwrap());

        let result = ConfigLoader::load();

        // Clean up environment variable
        std::env::remove_var("PYSENTRY_CONFIG");

        let loader = result.unwrap();
        assert_eq!(loader.config.defaults.format, "markdown");
        assert_eq!(loader.config_source, ConfigSource::PyProjectToml);
    }

    #[test]
    fn test_pyproject_used_when_no_pysentry_toml() {
        let temp_dir = TempDir::new().unwrap();

        // Create only pyproject.toml (no .pysentry.toml)
        fs::write(
            temp_dir.path().join("pyproject.toml"),
            r#"
[tool.pysentry]
version = 1
[tool.pysentry.defaults]
format = "sarif"
"#,
        )
        .unwrap();

        let result = ConfigLoader::discover_config_file_in(temp_dir.path());

        // Verify pyproject.toml is chosen
        let (path, source) = result.unwrap().unwrap();
        assert_eq!(source, ConfigSource::PyProjectToml);
        assert!(path.ends_with("pyproject.toml"));
    }

    #[test]
    fn test_pyproject_subtables_without_bare_header() {
        let temp_dir = TempDir::new().unwrap();
        let pyproject_path = temp_dir.path().join("pyproject.toml");

        // Valid TOML: sub-tables implicitly define [tool.pysentry] without a bare header
        let content = r#"
[project]
name = "test-project"

[tool.pysentry.defaults]
fail_on = "high"

[tool.pysentry.sources]
enabled = ["pypa", "osv"]
"#;

        fs::write(&pyproject_path, content).unwrap();

        let loader = ConfigLoader::load_from_file(&pyproject_path).unwrap();

        assert_eq!(loader.config.defaults.fail_on, "high");
        assert_eq!(loader.config.sources.enabled, vec!["pypa", "osv"]);
        // Unspecified fields should use defaults
        assert_eq!(loader.config.defaults.format, "human");
        assert_eq!(loader.config_source, ConfigSource::PyProjectToml);
    }

    #[test]
    fn test_pyproject_no_pysentry_subtables_returns_none() {
        let temp_dir = TempDir::new().unwrap();
        let pyproject_path = temp_dir.path().join("pyproject.toml");

        let content = r#"
[project]
name = "test-project"

[tool.black.defaults]
line-length = 100
"#;

        fs::write(&pyproject_path, content).unwrap();

        let result = ConfigLoader::try_load_from_pyproject(&pyproject_path).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_discover_pyproject_with_subtables_only() {
        let temp_dir = TempDir::new().unwrap();

        fs::write(
            temp_dir.path().join("pyproject.toml"),
            r#"
[project]
name = "test-project"

[tool.pysentry.defaults]
format = "json"
"#,
        )
        .unwrap();

        let result = ConfigLoader::discover_config_file_in(temp_dir.path());

        let (path, source) = result.unwrap().unwrap();
        assert_eq!(source, ConfigSource::PyProjectToml);
        assert!(path.ends_with("pyproject.toml"));
    }

    #[test]
    fn test_config_display_validation() {
        let mut config = Config::default();

        // Default display value is valid
        assert!(config.validate().is_ok());

        // Valid values
        config.defaults.display = "text".to_string();
        assert!(config.validate().is_ok());
        config.defaults.display = "table".to_string();
        assert!(config.validate().is_ok());

        // Invalid value should fail validation
        config.defaults.display = "invalid".to_string();
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("Invalid display mode"));
    }

    #[test]
    fn test_policy_config_round_trips() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join(".pysentry.toml");

        let content = r#"
version = 1

[sources]
fail_on_partial = false

[ignore]
packages = ["internal-pkg"]

[groups.dev]
fail_on = "critical"
"#;
        fs::write(&config_path, content).unwrap();
        let loader = ConfigLoader::load_from_file(&config_path).unwrap();
        assert!(!loader.config.sources.fail_on_partial);
        assert_eq!(loader.config.ignore.packages, vec!["internal-pkg"]);
        assert_eq!(
            loader.config.groups.get("dev").map(|g| g.fail_on.as_str()),
            Some("critical")
        );
    }

    #[test]
    fn test_fail_on_partial_defaults_true() {
        assert!(Config::default().sources.fail_on_partial);
    }

    #[test]
    fn test_invalid_group_fail_on_level_rejected() {
        let mut config = Config::default();
        config.groups.insert(
            "dev".to_string(),
            GroupPolicy {
                fail_on: "bogus".to_string(),
            },
        );
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("groups.dev.fail_on"));
    }

    #[test]
    fn test_ambiguous_group_names_rejected() {
        let mut config = Config::default();
        config.groups.insert(
            "my_group".to_string(),
            GroupPolicy {
                fail_on: "high".to_string(),
            },
        );
        config.groups.insert(
            "my-group".to_string(),
            GroupPolicy {
                fail_on: "low".to_string(),
            },
        );
        let err = config.validate().unwrap_err();
        assert!(err.to_string().contains("ambiguous group policy"));
    }

    #[test]
    fn test_config_parses_groups_field() {
        let temp_dir = TempDir::new().unwrap();
        let config_path = temp_dir.path().join(".pysentry.toml");

        let content = r#"
version = 1

[defaults]
groups = ["polars"]
"#;
        fs::write(&config_path, content).unwrap();
        let loader = ConfigLoader::load_from_file(&config_path).unwrap();
        assert_eq!(loader.config.defaults.groups, vec!["polars"]);
    }
}
