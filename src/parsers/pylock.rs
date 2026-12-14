// SPDX-License-Identifier: MIT

use super::{
    manifest_reader, DependencySource, DependencyType, ParsedDependency, ProjectParser, SkipReason,
    SkippedPackage,
};
use crate::{
    types::{PackageName, Version},
    AuditError, Result,
};
use async_trait::async_trait;
use serde::Deserialize;
use std::collections::{HashMap, HashSet};
use std::path::Path;
use std::str::FromStr;
use tracing::{debug, warn};

#[derive(Debug, Deserialize)]
struct PyLock {
    #[serde(rename = "lock-version")]
    lock_version: String,
    #[serde(rename = "created-by")]
    #[allow(dead_code)]
    created_by: String,
    #[serde(default)]
    #[allow(dead_code)]
    environments: Option<Vec<String>>,
    #[serde(rename = "requires-python")]
    #[serde(default)]
    #[allow(dead_code)]
    requires_python: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    extras: Vec<String>,
    #[serde(rename = "dependency-groups")]
    #[serde(default)]
    #[allow(dead_code)]
    dependency_groups: Vec<String>,
    #[serde(rename = "default-groups")]
    #[serde(default)]
    #[allow(dead_code)]
    default_groups: Vec<String>,
    // PEP 751 names this table `[[packages]]` and makes it required. With a default, a file
    // without it (e.g. the singular `[[package]]` of the PEP's first draft) scanned as zero
    // packages and exited 0; a parse error is the honest result.
    packages: Vec<PyLockPackage>,
}

impl PyLock {
    /// Whether any package carries the `dependencies` key. PEP 751 makes the key optional and
    /// uv and pip leave it out; an explicit `dependencies = []` is a record.
    fn records_dependencies(&self) -> bool {
        self.packages
            .iter()
            .any(|package| package.dependencies.is_some())
    }
}

#[derive(Debug, Clone, Deserialize)]
struct PyLockPackage {
    name: String,
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    marker: Option<String>,
    #[serde(rename = "requires-python")]
    #[serde(default)]
    #[allow(dead_code)]
    requires_python: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    dependencies: Option<Vec<PyLockDependency>>,
    #[serde(default)]
    vcs: Option<PyLockVcsSource>,
    #[serde(default)]
    directory: Option<PyLockDirectorySource>,
    #[serde(default)]
    archive: Option<PyLockArchiveSource>,
    #[serde(default)]
    #[allow(dead_code)]
    sdist: Option<PyLockSdistSource>,
    #[serde(default)]
    #[allow(dead_code)]
    wheels: Vec<PyLockWheelSource>,
    #[serde(default)]
    #[allow(dead_code)]
    index: Option<String>,
    #[serde(skip)]
    #[allow(dead_code)]
    attestation_identities: Vec<serde_json::Value>,
}

#[derive(Debug, Clone, Deserialize)]
struct PyLockDependency {
    #[allow(dead_code)]
    name: String,
    #[serde(default)]
    #[allow(dead_code)]
    version: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct PyLockVcsSource {
    #[serde(rename = "type")]
    #[allow(dead_code)]
    vcs_type: String,
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(rename = "requested-revision")]
    #[serde(default)]
    #[allow(dead_code)]
    requested_revision: Option<String>,
    #[serde(rename = "commit-id")]
    commit_id: String,
    #[serde(default)]
    #[allow(dead_code)]
    subdirectory: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct PyLockDirectorySource {
    #[allow(dead_code)]
    path: String,
    #[serde(default)]
    #[allow(dead_code)]
    editable: bool,
    #[serde(default)]
    #[allow(dead_code)]
    subdirectory: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct PyLockArchiveSource {
    #[serde(default)]
    url: Option<String>,
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    size: Option<u64>,
    #[serde(default)]
    #[allow(dead_code)]
    upload_time: Option<String>,
    #[allow(dead_code)]
    hashes: HashMap<String, String>,
    #[serde(default)]
    #[allow(dead_code)]
    subdirectory: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
struct PyLockSdistSource {
    #[serde(default)]
    #[allow(dead_code)]
    name: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    url: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    path: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    size: Option<u64>,
    #[serde(default)]
    #[allow(dead_code)]
    upload_time: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    hashes: HashMap<String, String>,
}

#[derive(Debug, Clone, Deserialize)]
struct PyLockWheelSource {
    #[serde(default)]
    #[allow(dead_code)]
    name: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    url: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    path: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    size: Option<u64>,
    #[serde(default)]
    #[allow(dead_code)]
    upload_time: Option<String>,
    #[serde(default)]
    #[allow(dead_code)]
    hashes: HashMap<String, String>,
}

/// Best-effort parent → children edge map from a pylock.toml, for transitive-root
/// attribution (see `parsers::graph`). PEP 751 records each package's edges under its
/// `dependencies` array. A missing or unparseable file yields an empty map, never an error.
pub async fn pylock_edges(project_dir: &Path) -> HashMap<PackageName, HashSet<PackageName>> {
    let Ok(content) = tokio::fs::read_to_string(project_dir.join("pylock.toml")).await else {
        return HashMap::new();
    };
    let Ok(lock) = PyLockParser::deserialize_pylock(&content) else {
        return HashMap::new();
    };

    crate::parsers::reachability::union_edges(lock.packages.iter().map(|pkg| {
        let children = pkg
            .dependencies
            .iter()
            .flatten()
            .map(|dep| PackageName::new(&dep.name))
            .collect();
        (PackageName::new(&pkg.name), children)
    }))
}

/// Every package name of the `pylock.toml` in `project_dir`, when the file has packages and
/// none of them records `dependencies`; `None` for any other file, a missing one included.
/// Like [`pylock_edges`], it reads only the plain `pylock.toml`, not a named variant.
///
/// Such a lock cannot show what the main dependencies pull in, so per-group policy has to
/// treat all of its packages as main-reachable.
pub async fn pylock_packages_without_dependency_records(
    project_dir: &Path,
) -> Option<HashSet<PackageName>> {
    let content = tokio::fs::read_to_string(project_dir.join("pylock.toml"))
        .await
        .ok()?;
    let lock = PyLockParser::deserialize_pylock(&content).ok()?;
    if lock.packages.is_empty() || lock.records_dependencies() {
        return None;
    }
    Some(
        lock.packages
            .iter()
            .map(|package| PackageName::new(&package.name))
            .collect(),
    )
}

pub struct PyLockParser {
    groups: Option<HashSet<String>>,
}

impl Default for PyLockParser {
    fn default() -> Self {
        Self::new()
    }
}

impl PyLockParser {
    pub fn new() -> Self {
        Self { groups: None }
    }

    pub(crate) fn with_groups(mut self, groups: Option<HashSet<String>>) -> Self {
        self.groups = groups;
        self
    }

    fn is_pylock_file(filename: &str) -> bool {
        filename == "pylock.toml"
            || (filename.starts_with("pylock.")
                && filename.ends_with(".toml")
                && filename.len() > 11)
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    fn find_pylock_files(&self, project_path: &Path) -> Vec<std::path::PathBuf> {
        let mut pylock_files = Vec::new();

        if let Ok(entries) = std::fs::read_dir(project_path) {
            for entry in entries.flatten() {
                if let Some(filename) = entry.file_name().to_str() {
                    if Self::is_pylock_file(filename) {
                        pylock_files.push(entry.path());
                    }
                }
            }
        }

        pylock_files.sort_by(|a, b| {
            let a_name = a.file_name().and_then(|n| n.to_str()).unwrap_or("");
            let b_name = b.file_name().and_then(|n| n.to_str()).unwrap_or("");

            // pylock.toml comes first
            if a_name == "pylock.toml" && b_name != "pylock.toml" {
                std::cmp::Ordering::Less
            } else if a_name != "pylock.toml" && b_name == "pylock.toml" {
                std::cmp::Ordering::Greater
            } else {
                a_name.cmp(b_name)
            }
        });

        pylock_files
    }

    fn determine_source_from_package(&self, package: &PyLockPackage) -> DependencySource {
        if let Some(vcs) = &package.vcs {
            let url = vcs
                .url
                .clone()
                .or_else(|| vcs.path.clone())
                .unwrap_or_default();
            return DependencySource::Git {
                url,
                rev: Some(vcs.commit_id.clone()),
            };
        }

        if let Some(_directory) = &package.directory {
            return DependencySource::Path;
        }

        if let Some(archive) = &package.archive {
            if let Some(url) = &archive.url {
                return DependencySource::Url(url.clone());
            } else if archive.path.is_some() {
                return DependencySource::Path;
            }
        }

        // PEP 751 makes only `vcs`, `directory` and `archive` direct URL references. `sdist`
        // and `wheels` are a released version's files, so they stay `Registry` whatever their
        // `url`/`path` says and whether or not the optional `index` key is present: pip and
        // pdm never write `index`.
        DependencySource::Registry
    }
}

#[async_trait]
impl ProjectParser for PyLockParser {
    fn name(&self) -> &'static str {
        "pylock.toml"
    }

    fn can_parse(&self, project_path: &Path) -> bool {
        // Fast path: single stat for the primary PEP 751 filename
        if project_path.join("pylock.toml").exists() {
            return true;
        }
        // Slow path: scan for named variants (pylock.<name>.toml)
        std::fs::read_dir(project_path)
            .ok()
            .into_iter()
            .flatten()
            .flatten()
            .any(|e| e.file_name().to_str().is_some_and(Self::is_pylock_file))
    }

    fn priority(&self) -> u8 {
        1
    }

    async fn parse_dependencies(
        &self,
        project_path: &Path,
        _include_dev: bool,
        include_optional: bool,
        direct_only: bool,
    ) -> Result<(Vec<ParsedDependency>, Vec<SkippedPackage>)> {
        #[cfg(feature = "hotpath")]
        let _hp_wall =
            hotpath::MeasurementGuardSync::new("pylock::parse_dependencies", false, false);
        let pylock_files = self.find_pylock_files(project_path);

        if pylock_files.is_empty() {
            return Err(AuditError::NoDependencyInfo);
        }

        // invariant: emptiness checked above, so index 0 always exists.
        #[allow(clippy::indexing_slicing)]
        let pylock_path = &pylock_files[0];
        debug!("Reading pylock file: {}", pylock_path.display());

        let content = tokio::fs::read_to_string(pylock_path)
            .await
            .map_err(|e| AuditError::DependencyRead(Box::new(e)))?;

        let lock: PyLock = Self::deserialize_pylock(&content)?;

        self.validate_lock_version(&lock.lock_version)?;

        if lock.packages.is_empty() {
            warn!(
                "PyLock file contains no packages: {}",
                pylock_path.display()
            );
            return Ok((Vec::new(), Vec::new()));
        }

        debug!("Found {} packages in pylock file", lock.packages.len());

        // See lock.rs for the rationale: with `--group`, Some(empty) is a legitimate
        // narrow-to-nothing signal, not a "missing pyproject" fallback.
        let direct_set: HashSet<PackageName> =
            match manifest_reader::read_direct_deps_from_pyproject(
                &project_path.join("pyproject.toml"),
                self.groups.as_ref(),
            )
            .await?
            {
                Some(names) => names,
                None => {
                    warn!(
                    "No pyproject.toml found alongside pylock.toml — using graph inference for is_direct (diamond dependencies may be misclassified)"
                );
                    Self::infer_direct_deps(&lock.packages)
                }
            };

        let mut dependencies = Vec::new();
        let mut seen_packages = HashSet::new();
        let mut skipped_packages = Vec::new();

        for package in &lock.packages {
            let package_name = PackageName::new(&package.name);

            // PEP 751 repeats a package once per marker-selected version, and each of them
            // gets installed somewhere, so only an exact (name, version) repeat is dropped.
            if !seen_packages.insert((package_name.clone(), package.version.clone())) {
                continue;
            }

            let version = match &package.version {
                Some(version_str) => match Version::from_str(version_str) {
                    Ok(v) => v,
                    Err(e) => {
                        debug!(
                            "Skipping package '{}' - invalid version '{}': {}",
                            package_name, version_str, e
                        );
                        skipped_packages.push(SkippedPackage {
                            name: package_name,
                            reason: SkipReason::Other(format!("invalid version: {version_str}")),
                        });
                        continue;
                    }
                },
                None => {
                    debug!(
                        "Skipping package '{}' - no version information",
                        package_name
                    );
                    skipped_packages.push(SkippedPackage {
                        name: package_name,
                        reason: SkipReason::MissingVersion,
                    });
                    continue;
                }
            };

            let is_direct = direct_set.contains(&package_name);

            if direct_only && !is_direct {
                continue;
            }

            let dependency_type = DependencyType::Main;

            if !include_optional && dependency_type == DependencyType::Optional {
                debug!(
                    "Skipping {} - optional dependency with include_optional=false",
                    package_name
                );
                continue;
            }

            let source = self.determine_source_from_package(package);

            let dependency = ParsedDependency {
                name: package_name,
                version,
                is_direct,
                source,
                path: None, // TODO: Extract path for path dependencies
                source_file: Some("pylock.toml".to_string()),
            };

            dependencies.push(dependency);
        }

        if self.groups.is_some() {
            let seeds = direct_set.clone();
            // PEP 751 does not encode per-package optional-dependencies tables. Unlike
            // uv.lock (bug_005 fix in lock.rs) and poetry.lock (bug_005 fix in
            // poetry_lock.rs), there is no authoritative place to look up which
            // transitives a `mypkg[extra]` declaration activates, so extras-only
            // transitives cannot be recovered at reachability time. Edges therefore
            // only include each package's main dependencies.
            let edges =
                crate::parsers::reachability::union_edges(lock.packages.iter().map(|pkg| {
                    let key = PackageName::new(&pkg.name);
                    let vals: HashSet<PackageName> = pkg
                        .dependencies
                        .iter()
                        .flatten()
                        .map(|d| PackageName::new(&d.name))
                        .collect();
                    (key, vals)
                }));
            // `packages.dependencies` is optional in PEP 751, and a lock where no package
            // has the key gives the closure nothing to follow: it would keep the seeds and
            // silently drop everything they pull in. An explicit `dependencies = []` is a
            // record and is trusted. Nothing is lost, and the scan goes on, when there are
            // no seeds (the closure is empty whatever the edges) or no package beyond them.
            let lock_records_dependencies = lock.records_dependencies();
            let has_package_beyond_seeds = dependencies
                .iter()
                .any(|dependency| !seeds.contains(&dependency.name));
            if !lock_records_dependencies && !seeds.is_empty() && has_package_beyond_seeds {
                return Err(AuditError::DependencyRead(Box::new(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!(
                        "--group cannot be applied to {}: the file records no dependencies \
                         between its packages (`packages.dependencies` is optional in PEP 751), \
                         so the packages a group pulls in cannot be told apart from the rest. \
                         Scan a uv.lock or poetry.lock instead, or export a pylock.toml limited \
                         to the packages you want audited and scan it without --group.",
                        pylock_path.display()
                    ),
                ))));
            }
            let reachable = crate::parsers::reachability::reachable_closure(&seeds, &edges);
            dependencies.retain(|d| reachable.contains(&d.name));
        }

        debug!(
            "Scanned {} dependencies from pylock file",
            dependencies.len()
        );

        if !skipped_packages.is_empty() {
            debug!(
                "Skipped {} packages: {}",
                skipped_packages.len(),
                skipped_packages
                    .iter()
                    .map(|pkg| format!("• {} ({})", pkg.name, pkg.reason))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }

        Ok((dependencies, skipped_packages))
    }

    fn validate_dependencies(&self, dependencies: &[ParsedDependency]) -> Vec<String> {
        let mut warnings = Vec::new();

        if dependencies.is_empty() {
            warnings.push("No dependencies found in pylock file. This might indicate an issue with dependency resolution.".to_string());
            return warnings;
        }

        if dependencies.len() > 1000 {
            warnings.push(format!(
                "Found {} dependencies. This is a very large dependency tree that may take longer to audit.",
                dependencies.len()
            ));
        }

        warnings
    }
}

impl PyLockParser {
    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    fn deserialize_pylock(content: &str) -> Result<PyLock> {
        toml::from_str(content).map_err(AuditError::LockFileParse)
    }

    #[cfg_attr(feature = "hotpath", hotpath::measure)]
    fn infer_direct_deps(packages: &[PyLockPackage]) -> HashSet<PackageName> {
        let mut transitive_names: HashSet<PackageName> = HashSet::new();
        for package in packages {
            for dep in package.dependencies.iter().flatten() {
                transitive_names.insert(PackageName::new(&dep.name));
            }
        }
        packages
            .iter()
            .filter_map(|pkg| {
                let name = PackageName::new(&pkg.name);
                if transitive_names.contains(&name) {
                    None
                } else {
                    Some(name)
                }
            })
            .collect()
    }

    fn validate_lock_version(&self, version: &str) -> Result<()> {
        // Currently, only "1.0" is defined by PEP 751
        match version {
            "1.0" => Ok(()),
            v if v.starts_with("1.") => {
                // Same major version but different minor - warn but continue
                warn!(
                    "Unknown pylock format minor version '{}', but major version is supported. Proceeding with parsing.",
                    v
                );
                Ok(())
            }
            _ => {
                // Different major version - this is an error
                let error_msg = format!(
                    "Unsupported pylock format version '{version}'. Only version 1.x is supported."
                );
                Err(AuditError::other(error_msg))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    // Indexing into fixtures/parsed results is the norm in tests; a panic on a
    // bad index is an acceptable test failure.
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use std::path::PathBuf;
    use tempfile::TempDir;

    async fn create_test_pylock_file(content: &str, filename: &str) -> (TempDir, PathBuf) {
        let temp_dir = TempDir::new().unwrap();
        let lock_path = temp_dir.path().join(filename);
        let project_path = temp_dir.path().to_path_buf();
        tokio::fs::write(&lock_path, content).await.unwrap();
        (temp_dir, project_path)
    }

    #[tokio::test]
    async fn test_pylock_edges_from_dependencies_array() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "requests"
version = "2.28.1"
dependencies = [{ name = "urllib3" }, { name = "certifi" }]

[[packages]]
name = "urllib3"
version = "1.26.0"
"#;
        let (_temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        let edges = pylock_edges(&project_path).await;

        assert_eq!(
            edges.get(&PackageName::new("requests")),
            Some(&HashSet::from([
                PackageName::new("urllib3"),
                PackageName::new("certifi")
            ])),
            "edges come from each package's dependencies array"
        );
    }

    #[tokio::test]
    async fn test_parse_basic_pylock() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "requests"
version = "2.28.1"
"#;

        let (_temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        let parser = PyLockParser::new();

        assert!(parser.can_parse(&project_path));

        let result = parser
            .parse_dependencies(&project_path, false, false, false)
            .await;
        assert!(result.is_ok());

        let (dependencies, skipped) = result.unwrap();
        assert_eq!(dependencies.len(), 1);
        assert_eq!(skipped.len(), 0);
        assert_eq!(dependencies[0].name.to_string(), "requests");
        assert_eq!(
            dependencies[0].version,
            Version::from_str("2.28.1").unwrap()
        );
    }

    // PEP 751 repeats a package once per marker-selected version. Dedup by name alone
    // kept the first and silently dropped the rest.
    #[tokio::test]
    async fn test_pylock_keeps_every_pinned_version_of_a_package() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "django"
version = "4.2.16"
marker = "python_full_version < '3.10'"

[[packages]]
name = "django"
version = "5.1.2"
marker = "python_full_version >= '3.10'"

[[packages]]
name = "Django"
version = "5.1.2"
"#;

        let (_temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        let (deps, _) = PyLockParser::new()
            .parse_dependencies(&project_path, false, true, false)
            .await
            .unwrap();

        let versions: Vec<String> = deps.iter().map(|d| d.version.to_string()).collect();
        assert_eq!(
            versions,
            ["4.2.16", "5.1.2"],
            "both pinned versions are scanned, the exact repeat is dropped"
        );
    }

    // Verbatim `uv export --format pylock.toml` (uv 0.13.14) of a project pinning
    // `django==4.2.16; python_version < '3.10'` and `django==5.1.2; python_version >= '3.10'`.
    // Real files use `[[packages]]` and give every index package `sdist`/`wheels` URLs; the
    // parser read `[[package]]` (0 packages) and classed URLs as `Url` (matcher skips them).
    const UV_EXPORT_TWO_DJANGOS: &str = r#"# This file was autogenerated by uv via the following command:
#    uv export --format pylock.toml -o pylock.toml
lock-version = "1.0"
created-by = "uv"
requires-python = ">=3.9"

[[packages]]
name = "asgiref"
version = "3.11.1"
marker = "python_full_version < '3.10'"
index = "https://pypi.org/simple"
sdist = { url = "https://files.pythonhosted.org/packages/63/40/f03da1264ae8f7cfdbf9146542e5e7e8100a4c66ab48e791df9a03d3f6c0/asgiref-3.11.1.tar.gz", upload-time = 2026-02-03T13:30:14Z, size = 38550, hashes = { sha256 = "5f184dc43b7e763efe848065441eac62229c9f7b0475f41f80e207a114eda4ce" } }
wheels = [{ url = "https://files.pythonhosted.org/packages/5c/0a/a72d10ed65068e115044937873362e6e32fab1b7dce0046aeb224682c989/asgiref-3.11.1-py3-none-any.whl", upload-time = 2026-02-03T13:30:13Z, size = 24345, hashes = { sha256 = "e8667a091e69529631969fd45dc268fa79b99c92c5fcdda727757e52146ec133" } }]

[[packages]]
name = "asgiref"
version = "3.12.1"
marker = "python_full_version == '3.10.*'"
index = "https://pypi.org/simple"
sdist = { url = "https://files.pythonhosted.org/packages/e6/26/3b59f2bdae5f640389becb1f673cded775287f5fc4f816309d9ca9a3f93d/asgiref-3.12.1.tar.gz", upload-time = 2026-07-14T09:56:18Z, size = 42378, hashes = { sha256 = "59dcb51c272ad209d59bed5708a64a333083e86017d7fcdd67498eeab7784340" } }
wheels = [{ url = "https://files.pythonhosted.org/packages/c0/1b/54f4ad77cd8a584fa70746c47df988e002cf1ee1eba43364d46f87803647/asgiref-3.12.1-py3-none-any.whl", upload-time = 2026-07-14T09:56:16Z, size = 25478, hashes = { sha256 = "fe386d1c2bff7259ea95929266d12a8cf9a8b5a1c2598402967d8792e7a7c094" } }]

[[packages]]
name = "asgiref"
version = "3.13.0"
marker = "python_full_version >= '3.11'"
index = "https://pypi.org/simple"
sdist = { url = "https://files.pythonhosted.org/packages/6b/90/f5fce14e95fccf53b58e8e2c47cd84d40d105d64073ae1ac75166db150e0/asgiref-3.13.0.tar.gz", upload-time = 2026-10-23T08:13:14Z, size = 52941, hashes = { sha256 = "034cc8cbf72d00553b4be256703ac545120b4e50af13b49dec99da899aeeecb4" } }
wheels = [{ url = "https://files.pythonhosted.org/packages/2e/b0/ec211e1f7966247cb6469158d856bac9aa4c2fe13621bd6a352e4f850453/asgiref-3.13.0-py3-none-any.whl", upload-time = 2026-10-23T08:13:13Z, size = 27593, hashes = { sha256 = "f9596a2434512686473d50f96ff6207fbba49ae1a785dfac614df4aeb085674d" } }]

[[packages]]
name = "django"
version = "4.2.16"
marker = "python_full_version < '3.10'"
index = "https://pypi.org/simple"
sdist = { url = "https://files.pythonhosted.org/packages/65/d8/a607ee443b54a4db4ad28902328b906ae6218aa556fb9b3ac45c0bcb313d/Django-4.2.16.tar.gz", upload-time = 2024-09-03T14:02:02Z, size = 10436023, hashes = { sha256 = "6f1616c2786c408ce86ab7e10f792b8f15742f7b7b7460243929cb371e7f1dad" } }
wheels = [{ name = "django-4.2.16-py3-none-any.whl", url = "https://files.pythonhosted.org/packages/94/2c/6b6c7e493d5ea789416918658ebfa16be7a64c77610307497ed09a93c8c4/Django-4.2.16-py3-none-any.whl", upload-time = 2024-09-03T14:01:55Z, size = 7992936, hashes = { sha256 = "1ddc333a16fc139fd253035a1606bb24261951bbc3a6ca256717fa06cc41a898" } }]

[[packages]]
name = "django"
version = "5.1.2"
marker = "python_full_version >= '3.10'"
index = "https://pypi.org/simple"
sdist = { url = "https://files.pythonhosted.org/packages/9c/e5/a06e20c963b280af4aa9432bc694fbdeb1c8df9e28c2ffd5fbb71c4b1bec/Django-5.1.2.tar.gz", upload-time = 2024-10-08T14:53:12Z, size = 10711674, hashes = { sha256 = "bd7376f90c99f96b643722eee676498706c9fd7dc759f55ebfaf2c08ebcdf4f0" } }
wheels = [{ name = "django-5.1.2-py3-none-any.whl", url = "https://files.pythonhosted.org/packages/a3/b8/f205f2b8c44c6cdc555c4f56bbe85ceef7f67c0cf1caa8abe078bb7e32bd/Django-5.1.2-py3-none-any.whl", upload-time = 2024-10-08T14:53:05Z, size = 8276058, hashes = { sha256 = "f11aa87ad8d5617171e3f77e1d5d16f004b79a2cf5d2e1d2b97a6a1f8e9ba5ed" } }]

[[packages]]
name = "sqlparse"
version = "0.5.5"
marker = "python_full_version < '3.10'"
index = "https://pypi.org/simple"
sdist = { url = "https://files.pythonhosted.org/packages/90/76/437d71068094df0726366574cf3432a4ed754217b436eb7429415cf2d480/sqlparse-0.5.5.tar.gz", upload-time = 2025-12-19T07:17:45Z, size = 120815, hashes = { sha256 = "e20d4a9b0b8585fdf63b10d30066c7c94c5d7a7ec47c889a2d83a3caa93ff28e" } }
wheels = [{ url = "https://files.pythonhosted.org/packages/49/4b/359f28a903c13438ef59ebeee215fb25da53066db67b305c125f1c6d2a25/sqlparse-0.5.5-py3-none-any.whl", upload-time = 2025-12-19T07:17:46Z, size = 46138, hashes = { sha256 = "12a08b3bf3eec877c519589833aed092e2444e68240a3577e8e26148acc7b1ba" } }]

[[packages]]
name = "sqlparse"
version = "0.6.1"
marker = "python_full_version >= '3.10'"
index = "https://pypi.org/simple"
sdist = { url = "https://files.pythonhosted.org/packages/7e/e0/361c764ea58cc1a75f7b4b424a74b08449db8bfa5e9199c7275999fdd1b9/sqlparse-0.6.1.tar.gz", upload-time = 2026-11-01T18:06:45Z, size = 182236, hashes = { sha256 = "ca722573f848ff2d30e40ea30f53a104b7dea7635ea9285891263eb2c58fb6e7" } }
wheels = [{ url = "https://files.pythonhosted.org/packages/df/ff/2fee788e82e75be8f210c65c5d103bf44c880e3769c884652a4cd911b8ba/sqlparse-0.6.1-py3-none-any.whl", upload-time = 2026-11-01T18:06:47Z, size = 51200, hashes = { sha256 = "3be5a72d04c873d690d7c6dedd33d6fae2ef82759881ceec02fc2efd0cba564f" } }]

[[packages]]
name = "typing-extensions"
version = "4.16.0"
marker = "python_full_version < '3.11'"
index = "https://pypi.org/simple"
sdist = { url = "https://files.pythonhosted.org/packages/f6/cc/6253133b5bb138fc3306cebfbda2c520f545d36b5be2c7255cc528bb45d6/typing_extensions-4.16.0.tar.gz", upload-time = 2026-07-02T08:40:05Z, size = 113555, hashes = { sha256 = "dc983d19a509c94dba722ee6abd33940f7c05a89e243c47e907eb4db6f1a43e5" } }
wheels = [{ url = "https://files.pythonhosted.org/packages/49/d3/b8441a820a491ddfc024b0b0cf0393375b75ea13866d9c66727e54c2fc80/typing_extensions-4.16.0-py3-none-any.whl", upload-time = 2026-07-02T08:40:04Z, size = 45571, hashes = { sha256 = "481caa481374e813c1b176ada14e97f1f67a4539ce9cfeb3f350d78d6370c2e8" } }]

[[packages]]
name = "tzdata"
version = "2026.6"
marker = "sys_platform == 'win32'"
index = "https://pypi.org/simple"
sdist = { url = "https://files.pythonhosted.org/packages/7a/29/6a1391d31cd00ff9e927215a224a880e1e84e826b64ba80a499e51c074d8/tzdata-2026.6.tar.gz", upload-time = 2026-10-28T09:57:09Z, size = 201017, hashes = { sha256 = "85d2cd9c09f81f0bb29db27759fc83af4f1e620efb814f8c5bf8b4cc4feece6d" } }
wheels = [{ url = "https://files.pythonhosted.org/packages/0a/66/9a06c2227fedfd4919f0eaaa8b94377d9730882a7e4f95823c9a331ab5e1/tzdata-2026.6-py2.py3-none-any.whl", upload-time = 2026-10-28T09:57:07Z, size = 348210, hashes = { sha256 = "0a10eec6e13ef16b627fabed9a5f2ba61a62b1c67f327305f4e7e412a70b4aec" } }]
"#;

    #[tokio::test]
    async fn test_real_uv_export_scans_every_package_as_registry() {
        let (_temp_dir, project_path) =
            create_test_pylock_file(UV_EXPORT_TWO_DJANGOS, "pylock.toml").await;
        let (deps, skipped) = PyLockParser::new()
            .parse_dependencies(&project_path, false, true, false)
            .await
            .unwrap();

        let pinned: Vec<String> = deps
            .iter()
            .map(|d| format!("{}=={}", d.name, d.version))
            .collect();
        assert_eq!(
            pinned,
            [
                "asgiref==3.11.1",
                "asgiref==3.12.1",
                "asgiref==3.13.0",
                "django==4.2.16",
                "django==5.1.2",
                "sqlparse==0.5.5",
                "sqlparse==0.6.1",
                "typing-extensions==4.16.0",
                "tzdata==2026.6",
            ],
            "every [[packages]] entry is scanned, both Django versions included"
        );
        assert!(skipped.is_empty());
        for dep in &deps {
            assert!(
                matches!(dep.source, DependencySource::Registry),
                "{} {} must be Registry (index package), got {:?}",
                dep.name,
                dep.version,
                dep.source
            );
        }
    }

    // The singular `[[package]]` exists only in PEP 751's first drafts (July 2024); no tool
    // writes it. Without the required `[[packages]]`, the file is invalid, not empty.
    #[tokio::test]
    async fn test_singular_package_table_is_rejected() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[package]]
name = "django"
version = "4.2.16"
"#;
        let (_temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        let result = PyLockParser::new()
            .parse_dependencies(&project_path, false, true, false)
            .await;

        assert!(
            matches!(result, Err(AuditError::LockFileParse(_))),
            "a file without [[packages]] must fail to parse, got {result:?}"
        );
    }

    #[tokio::test]
    async fn test_parse_named_pylock_file() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "numpy"
version = "1.24.0"
"#;

        let (_temp_dir, project_path) =
            create_test_pylock_file(lock_content, "pylock.production.toml").await;
        let parser = PyLockParser::new();

        assert!(parser.can_parse(&project_path));

        let result = parser
            .parse_dependencies(&project_path, false, false, false)
            .await;
        assert!(result.is_ok());

        let (dependencies, _) = result.unwrap();
        assert_eq!(dependencies.len(), 1);
        assert_eq!(dependencies[0].name.to_string(), "numpy");
    }

    #[test]
    fn test_is_pylock_file() {
        assert!(PyLockParser::is_pylock_file("pylock.toml"));
        assert!(PyLockParser::is_pylock_file("pylock.dev.toml"));
        assert!(PyLockParser::is_pylock_file("pylock.production.toml"));
        assert!(!PyLockParser::is_pylock_file("pyproject.toml"));
        assert!(!PyLockParser::is_pylock_file("poetry.lock"));
        assert!(!PyLockParser::is_pylock_file("pylock")); // No .toml extension
        assert!(!PyLockParser::is_pylock_file("pylock.toml.bak")); // Doesn't end with .toml
    }

    #[tokio::test]
    async fn test_version_validation() {
        let parser = PyLockParser::new();

        // Valid version
        assert!(parser.validate_lock_version("1.0").is_ok());

        // Same major, different minor (should warn but succeed)
        assert!(parser.validate_lock_version("1.1").is_ok());

        // Different major version (should fail)
        assert!(parser.validate_lock_version("2.0").is_err());
    }

    #[tokio::test]
    async fn test_package_without_version() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "requests"

[[packages]]
name = "numpy"
version = "1.24.0"
"#;

        let (_temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        let parser = PyLockParser::new();

        let result = parser
            .parse_dependencies(&project_path, false, false, false)
            .await;
        assert!(result.is_ok());

        let (dependencies, skipped) = result.unwrap();
        assert_eq!(dependencies.len(), 1); // Only numpy should be included
        assert_eq!(skipped.len(), 1); // requests should be skipped
        assert_eq!(dependencies[0].name.to_string(), "numpy");
        assert_eq!(skipped[0].name.to_string(), "requests");
    }

    #[tokio::test]
    async fn test_vcs_source_detection() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "requests"
version = "2.28.1"

[packages.vcs]
type = "git"
url = "https://github.com/psf/requests.git"
commit-id = "abc123"
"#;

        let (_temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        let parser = PyLockParser::new();

        let (dependencies, _) = parser
            .parse_dependencies(&project_path, false, false, false)
            .await
            .unwrap();

        assert_eq!(dependencies.len(), 1);
        let dep = &dependencies[0];
        assert_eq!(dep.name.to_string(), "requests");
        match &dep.source {
            DependencySource::Git { url, rev } => {
                assert_eq!(url, "https://github.com/psf/requests.git");
                assert_eq!(rev.as_ref().unwrap(), "abc123");
            }
            _ => panic!("Expected Git source"),
        }
    }

    #[tokio::test]
    async fn test_wheel_source_detection() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "requests"
version = "2.28.1"

[[packages.wheels]]
name = "requests-2.28.1-py3-none-any.whl"
url = "https://files.pythonhosted.org/packages/.../requests-2.28.1-py3-none-any.whl"
size = 62826
[packages.wheels.hashes]
sha256 = "7c5599b102feddaa661c826c56ab4fee28bfd17f5abca1ebbe3e7f19d7c97deff"
"#;

        let (_temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        let parser = PyLockParser::new();

        let (dependencies, _) = parser
            .parse_dependencies(&project_path, false, false, false)
            .await
            .unwrap();

        assert_eq!(dependencies.len(), 1);
        let dep = &dependencies[0];
        assert_eq!(dep.name.to_string(), "requests");
        // A wheel URL is where a released version's file lives, not a direct reference;
        // `Url` here made the matcher skip every package of a real pylock.toml.
        assert!(
            matches!(dep.source, DependencySource::Registry),
            "got {:?}",
            dep.source
        );
    }

    #[tokio::test]
    async fn test_directory_source_detection() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "local-package"
version = "0.1.0"

[packages.directory]
path = "./local-package"
editable = true
"#;

        let (_temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        let parser = PyLockParser::new();

        let (dependencies, _) = parser
            .parse_dependencies(&project_path, false, false, false)
            .await
            .unwrap();

        assert_eq!(dependencies.len(), 1);
        let dep = &dependencies[0];
        assert_eq!(dep.name.to_string(), "local-package");
        match &dep.source {
            DependencySource::Path => {
                // Expected path source
            }
            _ => panic!("Expected Path source for directory"),
        }
    }

    #[tokio::test]
    async fn test_multiple_pylock_files_preference() {
        // Create multiple pylock files
        let temp_dir = TempDir::new().unwrap();
        let project_path = temp_dir.path().to_path_buf();

        // Create pylock.toml (preferred)
        let preferred_content = r#"
lock-version = "1.0"
created-by = "preferred-tool"

[[packages]]
name = "preferred-package"
version = "1.0.0"
"#;
        tokio::fs::write(project_path.join("pylock.toml"), preferred_content)
            .await
            .unwrap();

        // Create pylock.dev.toml (should not be used)
        let dev_content = r#"
lock-version = "1.0"
created-by = "dev-tool"

[[packages]]
name = "dev-package"
version = "1.0.0"
"#;
        tokio::fs::write(project_path.join("pylock.dev.toml"), dev_content)
            .await
            .unwrap();

        let parser = PyLockParser::new();
        let (dependencies, _) = parser
            .parse_dependencies(&project_path, false, false, false)
            .await
            .unwrap();

        // Should use pylock.toml, not pylock.dev.toml
        assert_eq!(dependencies.len(), 1);
        assert_eq!(dependencies[0].name.to_string(), "preferred-package");
    }

    #[tokio::test]
    async fn test_empty_packages_list() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"
packages = []
"#;

        let (_temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        let parser = PyLockParser::new();

        let result = parser
            .parse_dependencies(&project_path, false, false, false)
            .await;
        assert!(result.is_ok());

        let (dependencies, skipped) = result.unwrap();
        assert_eq!(dependencies.len(), 0);
        assert_eq!(skipped.len(), 0);
    }

    #[tokio::test]
    async fn test_pylock_is_direct_with_companion() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "django"
version = "4.2.0"
dependencies = [{name = "certifi"}]

[[packages]]
name = "certifi"
version = "2024.1.1"
"#;
        let pyproject_content = r#"
[project]
name = "myapp"
dependencies = ["django>=4.2"]
"#;

        let (temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        tokio::fs::write(temp_dir.path().join("pyproject.toml"), pyproject_content)
            .await
            .unwrap();

        let parser = PyLockParser::new();
        let (deps, _) = parser
            .parse_dependencies(&project_path, false, false, false)
            .await
            .unwrap();

        let django = deps
            .iter()
            .find(|d| d.name == PackageName::new("django"))
            .unwrap();
        let certifi = deps
            .iter()
            .find(|d| d.name == PackageName::new("certifi"))
            .unwrap();
        assert!(django.is_direct, "django should be direct");
        assert!(!certifi.is_direct, "certifi should be transitive");
    }

    #[tokio::test]
    async fn test_pylock_direct_only_filters_transitive() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "django"
version = "4.2.0"
dependencies = [{name = "certifi"}]

[[packages]]
name = "certifi"
version = "2024.1.1"
"#;
        let pyproject_content = r#"
[project]
name = "myapp"
dependencies = ["django>=4.2"]
"#;

        let (temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        tokio::fs::write(temp_dir.path().join("pyproject.toml"), pyproject_content)
            .await
            .unwrap();

        let parser = PyLockParser::new();
        let (deps, _) = parser
            .parse_dependencies(&project_path, false, false, true)
            .await
            .unwrap();

        assert_eq!(deps.len(), 1);
        assert_eq!(deps[0].name, PackageName::new("django"));
    }

    #[tokio::test]
    async fn test_pylock_inference_fallback_no_companion() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "requests"
version = "2.31.0"
dependencies = [{name = "certifi"}]

[[packages]]
name = "certifi"
version = "2024.1.1"
"#;

        let (_temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        let parser = PyLockParser::new();
        let (deps, _) = parser
            .parse_dependencies(&project_path, false, false, false)
            .await
            .unwrap();

        assert_eq!(deps.len(), 2, "all packages should be classified");
        let requests = deps
            .iter()
            .find(|d| d.name == PackageName::new("requests"))
            .unwrap();
        let certifi = deps
            .iter()
            .find(|d| d.name == PackageName::new("certifi"))
            .unwrap();
        assert!(requests.is_direct, "requests should be inferred as direct");
        assert!(
            !certifi.is_direct,
            "certifi should be inferred as transitive"
        );
    }

    // a -> b; c -> d. Seed = {a}. Reachable = {a, b}. Unreachable = {c, d}.
    #[tokio::test]
    async fn test_pylock_reachability_closure_drops_unreachable() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "a"
version = "1.0.0"
dependencies = [{name = "b"}]

[[packages]]
name = "b"
version = "1.0.0"

[[packages]]
name = "c"
version = "1.0.0"
dependencies = [{name = "d"}]

[[packages]]
name = "d"
version = "1.0.0"
"#;
        let pyproject_content = r#"
[project]
name = "myapp"
dependencies = ["a>=1.0"]
"#;

        let (temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        tokio::fs::write(temp_dir.path().join("pyproject.toml"), pyproject_content)
            .await
            .unwrap();

        let parser = PyLockParser::new().with_groups(Some(HashSet::from(["dev".to_string()])));
        let (deps, _) = parser
            .parse_dependencies(&project_path, false, false, false)
            .await
            .unwrap();

        let names: HashSet<String> = deps.iter().map(|d| d.name.to_string()).collect();
        assert!(names.contains("a"), "a must be included (direct seed)");
        assert!(names.contains("b"), "b must be included (reachable from a)");
        assert!(!names.contains("c"), "c must be dropped (unreachable)");
        assert!(!names.contains("d"), "d must be dropped (unreachable)");
    }

    // a -> b -> c (linear chain). All reachable from seed {a}.
    #[tokio::test]
    async fn test_pylock_reachability_includes_transitive() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "a"
version = "1.0.0"
dependencies = [{name = "b"}]

[[packages]]
name = "b"
version = "1.0.0"
dependencies = [{name = "c"}]

[[packages]]
name = "c"
version = "1.0.0"
"#;
        let pyproject_content = r#"
[project]
name = "myapp"
dependencies = ["a>=1.0"]
"#;

        let (temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        tokio::fs::write(temp_dir.path().join("pyproject.toml"), pyproject_content)
            .await
            .unwrap();

        let parser = PyLockParser::new().with_groups(Some(HashSet::from(["dev".to_string()])));
        let (deps, _) = parser
            .parse_dependencies(&project_path, false, false, false)
            .await
            .unwrap();

        let names: HashSet<String> = deps.iter().map(|d| d.name.to_string()).collect();
        assert!(names.contains("a"));
        assert!(names.contains("b"));
        assert!(names.contains("c"));
    }

    // Parses `lock_content` next to `pyproject_content` with the `dev` group selected.
    async fn parse_with_dev_group(
        lock_content: &str,
        pyproject_content: &str,
        direct_only: bool,
    ) -> Result<Vec<String>> {
        let (temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        tokio::fs::write(temp_dir.path().join("pyproject.toml"), pyproject_content)
            .await
            .unwrap();

        let parser = PyLockParser::new().with_groups(Some(HashSet::from(["dev".to_string()])));
        let (deps, _) = parser
            .parse_dependencies(&project_path, false, false, direct_only)
            .await?;
        let mut names: Vec<String> = deps.iter().map(|d| d.name.to_string()).collect();
        names.sort();
        Ok(names)
    }

    // Two packages, neither with a `dependencies` key, as uv and pip export them.
    const LOCK_WITHOUT_DEPENDENCY_KEYS: &str = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "a"
version = "1.0.0"

[[packages]]
name = "b"
version = "1.0.0"
"#;

    // With a group selected the closure kept the seed `a` and silently dropped `b`, which
    // may be exactly what `a` pulls in.
    #[tokio::test]
    async fn test_pylock_group_without_dependency_keys_is_rejected() {
        let pyproject = "[project]\nname = \"myapp\"\ndependencies = [\"a>=1.0\"]\n";

        let error = parse_with_dev_group(LOCK_WITHOUT_DEPENDENCY_KEYS, pyproject, false)
            .await
            .unwrap_err()
            .to_string();

        assert!(
            error.contains("--group cannot be applied") && error.contains("packages.dependencies"),
            "the error names the flag and the missing key: {error}"
        );
    }

    // Every package in the lock is a seed, so the closure has nothing to drop.
    #[tokio::test]
    async fn test_pylock_group_without_dependency_keys_accepts_seed_only_lock() {
        let pyproject = "[project]\nname = \"myapp\"\ndependencies = [\"a>=1.0\", \"b>=1.0\"]\n";

        let names = parse_with_dev_group(LOCK_WITHOUT_DEPENDENCY_KEYS, pyproject, false)
            .await
            .unwrap();

        assert_eq!(names, vec!["a".to_string(), "b".to_string()]);
    }

    // `--direct-only` has already dropped `b`; the closure would not drop anything more.
    #[tokio::test]
    async fn test_pylock_group_without_dependency_keys_accepts_direct_only() {
        let pyproject = "[project]\nname = \"myapp\"\ndependencies = [\"a>=1.0\"]\n";

        let names = parse_with_dev_group(LOCK_WITHOUT_DEPENDENCY_KEYS, pyproject, true)
            .await
            .unwrap();

        assert_eq!(names, vec!["a".to_string()]);
    }

    // No seeds means an empty closure whatever the lock records, so nothing is refused.
    #[tokio::test]
    async fn test_pylock_group_without_dependency_keys_accepts_empty_group() {
        let pyproject = "[project]\nname = \"myapp\"\n\n[dependency-groups]\ndev = []\n";

        let names = parse_with_dev_group(LOCK_WITHOUT_DEPENDENCY_KEYS, pyproject, false)
            .await
            .unwrap();

        assert!(
            names.is_empty(),
            "an empty group selects nothing: {names:?}"
        );
    }

    // `dependencies = []` says the package has none: `b` is unreachable, not unknown.
    #[tokio::test]
    async fn test_pylock_group_trusts_explicit_empty_dependencies() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "a"
version = "1.0.0"
dependencies = []

[[packages]]
name = "b"
version = "1.0.0"
dependencies = []
"#;
        let pyproject = "[project]\nname = \"myapp\"\ndependencies = [\"a>=1.0\"]\n";

        let names = parse_with_dev_group(lock_content, pyproject, false)
            .await
            .unwrap();

        assert_eq!(names, vec!["a".to_string()]);
    }

    // groups=None: reachability block skipped; all packages returned.
    #[tokio::test]
    async fn test_pylock_groups_none_unchanged_behavior() {
        let lock_content = r#"
lock-version = "1.0"
created-by = "test-tool"

[[packages]]
name = "a"
version = "1.0.0"
dependencies = [{name = "b"}]

[[packages]]
name = "b"
version = "1.0.0"

[[packages]]
name = "c"
version = "1.0.0"
"#;
        let pyproject_content = r#"
[project]
name = "myapp"
dependencies = ["a>=1.0"]
"#;

        let (temp_dir, project_path) = create_test_pylock_file(lock_content, "pylock.toml").await;
        tokio::fs::write(temp_dir.path().join("pyproject.toml"), pyproject_content)
            .await
            .unwrap();

        // groups=None: no reachability filtering applied
        let parser = PyLockParser::new();
        let (deps, _) = parser
            .parse_dependencies(&project_path, false, false, false)
            .await
            .unwrap();

        let names: HashSet<String> = deps.iter().map(|d| d.name.to_string()).collect();
        assert!(names.contains("a"));
        assert!(names.contains("b"));
        assert!(
            names.contains("c"),
            "c must not be dropped when groups=None"
        );
    }
}
