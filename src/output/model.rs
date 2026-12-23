// SPDX-License-Identifier: MIT

use crate::maintenance::{MaintenanceCheckConfig, MaintenanceIssue, MaintenanceSummary};
use crate::parsers::DependencyStats;
use crate::vulnerability::database::Severity;
use crate::vulnerability::database::VulnerabilityMatch;
use crate::vulnerability::matcher::{DatabaseStats, FixAnalysis, FixSuggestion};
use chrono::{DateTime, Utc};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::OnceLock;

/// Render the " (via a, b, +N more)" suffix naming the top-level deps a transitive finding
/// traces back to, or "" when none are known. Up to three roots are listed by name; any
/// remainder collapses to a "+N more" count so the names stay informative without the line
/// growing unbounded. In the grid table the cell is additionally truncated to fit the
/// terminal width, so this can afford to be verbose.
pub fn via_suffix(roots: Option<&[crate::types::PackageName]>) -> String {
    const MAX_NAMED: usize = 3;
    match roots {
        Some(roots) if !roots.is_empty() => {
            let names = roots
                .iter()
                .take(MAX_NAMED)
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join(", ");
            match roots.len().saturating_sub(MAX_NAMED) {
                0 => format!(" (via {names})"),
                extra => format!(" (via {names}, +{extra} more)"),
            }
        }
        _ => String::new(),
    }
}

pub fn script_source_suffix(source_file: Option<&str>) -> String {
    match source_file {
        Some(source_file) if source_file.ends_with(".py") => format!(" @ {source_file}"),
        _ => String::new(),
    }
}

/// The smallest fixed version strictly greater than `installed` — the least-disruptive safe
/// upgrade across a possibly multi-branch `fixed_versions` list. `None` means every recorded
/// fix is on an older release line (a backport), so no forward upgrade applies here.
pub fn minimal_safe_upgrade<'a>(
    fixed_versions: &'a [crate::types::Version],
    installed: &crate::types::Version,
) -> Option<&'a crate::types::Version> {
    fixed_versions.iter().filter(|v| *v > installed).min()
}

/// Controls how much detail is included in the human-readable report
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DetailLevel {
    /// Summary + one-liner per vulnerability, no descriptions (default)
    Compact,
    /// Full vulnerability descriptions
    Detailed,
}

/// Controls the visual presentation style for compact mode output
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DisplayMode {
    /// Traditional text-based formatting (indented lines, manual spacing)
    Text,
    /// Structured table rendering via tabled (rounded borders, aligned columns)
    Table,
}

/// Why the run exits non-zero on vulnerabilities. Each failing finding is counted once:
/// malware always fails and unknown-severity findings fail on `fail_on_unknown`, so neither
/// is counted as reaching the threshold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailSummary {
    pub at_threshold: usize,
    pub unknown: usize,
    pub malware: usize,
    /// `fail_on` level label. With `at_threshold == 0` nothing reached it: it is only the
    /// configured level.
    pub threshold: String,
}

impl FailSummary {
    pub fn total(&self) -> usize {
        self.at_threshold + self.unknown + self.malware
    }

    /// The reason text shared by the human and markdown reports; `quote` wraps the level.
    /// Only the first part says "findings": "7 findings at or above 'high', 1 malware".
    pub fn reason(&self, quote: char) -> String {
        let noun = |count: usize| if count == 1 { "finding" } else { "findings" };
        let mut parts: Vec<String> = Vec::new();
        if self.at_threshold > 0 {
            let count = self.at_threshold;
            let threshold = &self.threshold;
            parts.push(format!(
                "{count} {} at or above {quote}{threshold}{quote}",
                noun(count)
            ));
        }
        if self.unknown > 0 {
            let count = self.unknown;
            parts.push(if parts.is_empty() {
                format!("{count} {} with unknown severity", noun(count))
            } else {
                format!("{count} with unknown severity")
            });
        }
        if self.malware > 0 {
            let count = self.malware;
            parts.push(if parts.is_empty() {
                format!("{count} malware {}", noun(count))
            } else {
                format!("{count} malware")
            });
        }
        parts.join(", ")
    }
}

/// A complete audit report containing all findings
#[derive(Debug)]
pub struct AuditReport {
    /// Timestamp when the audit was performed
    pub scan_time: DateTime<Utc>,
    /// Statistics about dependencies scanned
    pub dependency_stats: DependencyStats,
    /// Statistics about the vulnerability database
    pub database_stats: DatabaseStats,
    /// All vulnerability matches found
    pub matches: Vec<VulnerabilityMatch>,
    /// Analysis of available fixes
    pub fix_analysis: FixAnalysis,
    /// Warnings generated during the audit
    pub warnings: Vec<String>,
    /// PEP 792 maintenance issues (archived, deprecated, quarantined packages)
    pub maintenance_issues: Vec<MaintenanceIssue>,
    /// Top-level deps each transitive package traces back to (child → direct deps), for
    /// "transitive (via X)" display. Empty unless scanned from a lock file that records
    /// dependency edges (uv.lock, poetry.lock, pylock.toml).
    pub transitive_roots: HashMap<crate::types::PackageName, Vec<crate::types::PackageName>>,
    /// Vulnerability sources that failed to fetch. Non-empty means the scan is incomplete
    /// (partial): findings reflect only the sources that succeeded. Empty on a full scan.
    pub failed_sources: Vec<String>,
    /// Set when the run exits non-zero on vulnerabilities. `None` means no vulnerability
    /// triggered the exit condition.
    pub fail_summary: Option<FailSummary>,
    cached_summary: OnceLock<AuditSummary>,
}

impl Clone for AuditReport {
    fn clone(&self) -> Self {
        Self {
            scan_time: self.scan_time,
            dependency_stats: self.dependency_stats.clone(),
            database_stats: self.database_stats.clone(),
            matches: self.matches.clone(),
            fix_analysis: self.fix_analysis.clone(),
            warnings: self.warnings.clone(),
            maintenance_issues: self.maintenance_issues.clone(),
            transitive_roots: self.transitive_roots.clone(),
            failed_sources: self.failed_sources.clone(),
            fail_summary: self.fail_summary.clone(),
            cached_summary: OnceLock::new(),
        }
    }
}

impl AuditReport {
    /// Create a new audit report
    pub fn new(
        dependency_stats: DependencyStats,
        database_stats: DatabaseStats,
        matches: Vec<VulnerabilityMatch>,
        fix_analysis: FixAnalysis,
        warnings: Vec<String>,
        maintenance_issues: Vec<MaintenanceIssue>,
    ) -> Self {
        Self {
            scan_time: Utc::now(),
            dependency_stats,
            database_stats,
            matches,
            fix_analysis,
            warnings,
            maintenance_issues,
            transitive_roots: HashMap::new(),
            failed_sources: Vec::new(),
            fail_summary: None,
            cached_summary: OnceLock::new(),
        }
    }

    /// Record the vulnerability sources that failed to fetch (partial scan). Empty = full scan.
    #[must_use]
    pub fn with_failed_sources(mut self, failed_sources: Vec<String>) -> Self {
        self.failed_sources = failed_sources;
        self
    }

    /// Record which findings trigger the exit condition, for the "why it failed" line. Pass
    /// `None` when nothing fails.
    #[must_use]
    pub fn with_fail_summary(mut self, fail_summary: Option<FailSummary>) -> Self {
        self.fail_summary = fail_summary;
        self
    }

    /// Attach the child → top-level-deps map used for "transitive (via X)" display.
    #[must_use]
    pub fn with_transitive_roots(
        mut self,
        transitive_roots: HashMap<crate::types::PackageName, Vec<crate::types::PackageName>>,
    ) -> Self {
        self.transitive_roots = transitive_roots;
        self
    }

    /// Top-level deps `package` traces back to, if known (only populated for lock-file scans).
    pub fn roots_of(
        &self,
        package: &crate::types::PackageName,
    ) -> Option<&[crate::types::PackageName]> {
        self.transitive_roots.get(package).map(Vec::as_slice)
    }

    /// Check if there are any maintenance issues
    pub fn has_maintenance_issues(&self) -> bool {
        !self.maintenance_issues.is_empty()
    }

    /// Get maintenance summary
    pub fn maintenance_summary(&self) -> MaintenanceSummary {
        MaintenanceSummary::from_issues(&self.maintenance_issues)
    }

    /// Check if the audit should fail based on maintenance config
    pub fn should_fail_on_maintenance(&self, config: &MaintenanceCheckConfig) -> bool {
        self.maintenance_summary().should_fail(config)
    }

    /// Check if the audit found any vulnerabilities
    pub fn has_vulnerabilities(&self) -> bool {
        !self.matches.is_empty()
    }

    /// (package, version, OSV page) of every malware record behind an active finding, sorted
    /// and without duplicates. Ignored findings are left out: the user already decided on them.
    pub fn malware_records(&self) -> BTreeSet<(String, String, String)> {
        self.matches
            .iter()
            .filter(|m| m.suppressed.is_none())
            .filter_map(|m| {
                let id = m.vulnerability.malware_id()?;
                Some((
                    m.package_name.to_string(),
                    m.installed_version.to_string(),
                    format!("https://osv.dev/vulnerability/{id}"),
                ))
            })
            .collect()
    }

    /// Findings in the order people read them: active first, suppressed after, each group in
    /// `matches` order. JSON and SARIF iterate `matches` itself, so their order stays.
    pub fn matches_for_display(&self) -> impl Iterator<Item = &VulnerabilityMatch> {
        let active = self.matches.iter().filter(|m| m.suppressed.is_none());
        let suppressed = self.matches.iter().filter(|m| m.suppressed.is_some());
        active.chain(suppressed)
    }

    /// Get summary statistics (cached)
    pub fn summary(&self) -> &AuditSummary {
        self.cached_summary.get_or_init(|| {
            let mut severity_counts = BTreeMap::new();
            let mut malware = 0;
            let mut package_counts = HashMap::new();

            for m in &self.matches {
                if m.vulnerability.is_malware() {
                    malware += 1;
                } else {
                    *severity_counts.entry(m.vulnerability.severity).or_insert(0) += 1;
                }
                // Counted per pinned version, the same unit as `total_packages_scanned`.
                *package_counts
                    .entry((m.package_name.clone(), m.installed_version.clone()))
                    .or_insert(0) += 1;
            }

            AuditSummary {
                total_packages_scanned: self.dependency_stats.total_packages,
                vulnerable_packages: package_counts.len(),
                total_vulnerabilities: self.matches.len(),
                severity_counts,
                malware,
                fixable_vulnerabilities: self.fix_analysis.fixable,
                unfixable_vulnerabilities: self.fix_analysis.unfixable,
            }
        })
    }
}

/// Summary statistics for an audit
#[derive(Debug, Clone)]
pub struct AuditSummary {
    pub total_packages_scanned: usize,
    pub vulnerable_packages: usize,
    pub total_vulnerabilities: usize,
    /// Findings per level, malware excluded: it is counted in `malware` whatever its level.
    pub severity_counts: BTreeMap<Severity, usize>,
    pub malware: usize,
    pub fixable_vulnerabilities: usize,
    pub unfixable_vulnerabilities: usize,
}

impl AuditSummary {
    pub fn counts_by_level(&self) -> &BTreeMap<Severity, usize> {
        &self.severity_counts
    }
}

#[cfg(test)]
mod via_suffix_tests {
    use super::via_suffix;
    use crate::types::PackageName;

    fn names(n: usize) -> Vec<PackageName> {
        (0..n)
            .map(|i| PackageName::new(&format!("dep{i}")))
            .collect()
    }

    #[test]
    fn lists_up_to_three_names() {
        assert_eq!(via_suffix(Some(&names(1))), " (via dep0)");
        assert_eq!(via_suffix(Some(&names(3))), " (via dep0, dep1, dep2)");
    }

    #[test]
    fn names_first_three_then_counts_the_rest() {
        assert_eq!(
            via_suffix(Some(&names(4))),
            " (via dep0, dep1, dep2, +1 more)"
        );
        assert_eq!(
            via_suffix(Some(&names(14))),
            " (via dep0, dep1, dep2, +11 more)"
        );
    }

    #[test]
    fn empty_or_none_is_blank() {
        assert_eq!(via_suffix(None), "");
        assert_eq!(via_suffix(Some(&[])), "");
    }
}

#[cfg(test)]
pub(crate) mod test_helpers {
    use super::*;
    use crate::maintenance::{MaintenanceIssue, MaintenanceIssueType};
    use crate::parsers::DependencyStats;
    use crate::types::{PackageName, Version};
    use crate::vulnerability::database::{Severity, Vulnerability, VulnerabilityMatch};
    use crate::vulnerability::matcher::{DatabaseStats, FixAnalysis};
    use std::collections::HashMap;
    use std::str::FromStr;

    pub fn create_test_report() -> AuditReport {
        let dependency_stats = DependencyStats {
            total_packages: 10,
            direct_packages: 5,
            transitive_packages: 5,
            by_source: {
                let mut map = HashMap::new();
                map.insert("Registry".to_string(), 10);
                map
            },
        };

        let database_stats = DatabaseStats {
            total_vulnerabilities: 100,
            total_packages: 50,
            severity_counts: HashMap::new(),
            packages_with_most_vulns: vec![],
        };

        let vulnerability = Vulnerability {
            id: "GHSA-test-1234".to_string(),
            summary: "Test vulnerability".to_string(),
            description: Some("A test vulnerability for unit testing".to_string()),
            severity: Severity::High,
            affected_versions: vec![],
            fixed_versions: vec![Version::from_str("1.5.0").unwrap()],
            references: vec!["https://example.com/advisory".to_string()],
            cvss_score: Some(7.5),
            cvss_version: None,
            published: None,
            modified: None,
            source: Some("test".to_string()),
            withdrawn: None,
            aliases: vec![],
        };

        let matches = vec![VulnerabilityMatch {
            package_name: PackageName::from_str("test-package").unwrap(),
            installed_version: Version::from_str("1.0.0").unwrap(),
            vulnerability,
            is_direct: true,
            source_file: None,
            groups: std::collections::BTreeSet::new(),
            suppressed: None,
        }];

        let fix_analysis = FixAnalysis {
            total_matches: 1,
            fixable: 1,
            unfixable: 0,
            fix_suggestions: vec![],
        };

        AuditReport::new(
            dependency_stats,
            database_stats,
            matches,
            fix_analysis,
            vec!["Test warning".to_string()],
            Vec::new(),
        )
    }

    /// A report with no findings over `total_packages` scanned packages.
    pub fn create_test_report_without_findings(total_packages: usize) -> AuditReport {
        AuditReport::new(
            DependencyStats {
                total_packages,
                direct_packages: total_packages,
                transitive_packages: 0,
                by_source: HashMap::new(),
            },
            DatabaseStats {
                total_vulnerabilities: 0,
                total_packages: 0,
                severity_counts: HashMap::new(),
                packages_with_most_vulns: vec![],
            },
            vec![],
            FixAnalysis {
                total_matches: 0,
                fixable: 0,
                unfixable: 0,
                fix_suggestions: vec![],
            },
            vec![],
            Vec::new(),
        )
    }

    /// Extended fixture with transitive deps, CVSS version data, and a maintenance issue.
    ///
    /// Used to test branches that `create_test_report` cannot reach:
    /// - `[transitive]` dependency tag
    /// - `cvss_version: Some(n)` version tag formatting
    /// - maintenance issue serialization (including the lowercase serde path)
    pub fn create_test_report_with_extras() -> AuditReport {
        let dependency_stats = DependencyStats {
            total_packages: 10,
            direct_packages: 5,
            transitive_packages: 5,
            by_source: {
                let mut map = HashMap::new();
                map.insert("Registry".to_string(), 10);
                map
            },
        };

        let database_stats = DatabaseStats {
            total_vulnerabilities: 100,
            total_packages: 50,
            severity_counts: HashMap::new(),
            packages_with_most_vulns: vec![],
        };

        let direct_vulnerability = Vulnerability {
            id: "GHSA-test-1234".to_string(),
            summary: "Direct vulnerability".to_string(),
            description: None,
            severity: Severity::High,
            affected_versions: vec![],
            fixed_versions: vec![],
            references: vec![],
            cvss_score: Some(7.5),
            cvss_version: None,
            published: None,
            modified: None,
            source: None,
            withdrawn: None,
            aliases: vec![],
        };

        let transitive_vulnerability = Vulnerability {
            id: "GHSA-trans-5678".to_string(),
            summary: "Transitive vulnerability".to_string(),
            description: None,
            severity: Severity::Medium,
            affected_versions: vec![],
            fixed_versions: vec![],
            references: vec![],
            cvss_score: Some(5.5),
            cvss_version: Some(3),
            published: None,
            modified: None,
            source: None,
            withdrawn: None,
            aliases: vec![],
        };

        let matches = vec![
            VulnerabilityMatch {
                package_name: PackageName::from_str("test-package").unwrap(),
                installed_version: Version::from_str("1.0.0").unwrap(),
                vulnerability: direct_vulnerability,
                is_direct: true,
                source_file: None,
                groups: std::collections::BTreeSet::new(),
                suppressed: None,
            },
            VulnerabilityMatch {
                package_name: PackageName::from_str("transitive-package").unwrap(),
                installed_version: Version::from_str("0.9.0").unwrap(),
                vulnerability: transitive_vulnerability,
                is_direct: false,
                source_file: None,
                groups: std::collections::BTreeSet::new(),
                suppressed: None,
            },
        ];

        let fix_analysis = FixAnalysis {
            total_matches: 2,
            fixable: 0,
            unfixable: 2,
            fix_suggestions: vec![],
        };

        let maintenance_issue = MaintenanceIssue::new(
            PackageName::from_str("old-lib").unwrap(),
            Version::from_str("2.0.0").unwrap(),
            MaintenanceIssueType::Deprecated,
            Some("Use new-lib instead".to_string()),
            true,
            Some("requirements.txt".to_string()),
        );

        AuditReport::new(
            dependency_stats,
            database_stats,
            matches,
            fix_analysis,
            vec![],
            vec![maintenance_issue],
        )
    }

    /// Fixture with multiple fix suggestions for the same package.
    ///
    /// Tests fix suggestion grouping, semantic version sort, and max-version consolidation.
    pub fn create_test_report_with_multiple_fixes() -> AuditReport {
        use crate::vulnerability::matcher::FixSuggestion;

        let dependency_stats = DependencyStats {
            total_packages: 5,
            direct_packages: 5,
            transitive_packages: 0,
            by_source: HashMap::new(),
        };

        let database_stats = DatabaseStats {
            total_vulnerabilities: 100,
            total_packages: 50,
            severity_counts: HashMap::new(),
            packages_with_most_vulns: vec![],
        };

        let fix_analysis = FixAnalysis {
            total_matches: 3,
            fixable: 3,
            unfixable: 0,
            fix_suggestions: vec![
                FixSuggestion {
                    package_name: PackageName::from_str("flask").unwrap(),
                    current_version: Version::from_str("2.3.1").unwrap(),
                    suggested_version: Version::from_str("2.4.0").unwrap(),
                    vulnerability_id: "CVE-2023-002".to_string(),
                },
                FixSuggestion {
                    package_name: PackageName::from_str("flask").unwrap(),
                    current_version: Version::from_str("2.3.1").unwrap(),
                    suggested_version: Version::from_str("3.0.0").unwrap(),
                    vulnerability_id: "CVE-2023-001".to_string(),
                },
                FixSuggestion {
                    package_name: PackageName::from_str("requests").unwrap(),
                    current_version: Version::from_str("2.28.0").unwrap(),
                    suggested_version: Version::from_str("2.31.0").unwrap(),
                    vulnerability_id: "GHSA-j8r2-6x86-q33q".to_string(),
                },
            ],
        };

        AuditReport::new(
            dependency_stats,
            database_stats,
            vec![],
            fix_analysis,
            vec![],
            vec![],
        )
    }
}

#[cfg(test)]
mod tests {
    use super::test_helpers::create_test_report;

    #[test]
    fn test_display_order_is_stable_within_active_and_suppressed() {
        use crate::vulnerability::database::SuppressionReason;

        let mut report = create_test_report();
        let template = report.matches.remove(0);
        for (id, suppressed) in [("a", true), ("b", false), ("c", true), ("d", false)] {
            let mut finding = template.clone();
            finding.vulnerability.id = id.to_string();
            finding.suppressed = suppressed.then_some(SuppressionReason::IgnoredId);
            report.matches.push(finding);
        }

        let displayed: Vec<&str> = report
            .matches_for_display()
            .map(|m| m.vulnerability.id.as_str())
            .collect();
        assert_eq!(displayed, ["b", "d", "a", "c"]);
    }

    #[test]
    fn test_fixes_are_grouped_per_pinned_version() {
        use crate::types::{PackageName, Version};
        use std::str::FromStr;

        // One package pinned at two versions needs two upgrade targets; grouping by name
        // alone showed only the higher one.
        let suggestion = |current: &str, suggested: &str| super::FixSuggestion {
            package_name: PackageName::new("django"),
            current_version: Version::from_str(current).unwrap(),
            suggested_version: Version::from_str(suggested).unwrap(),
            vulnerability_id: "TEST-1".to_string(),
        };
        let suggestions = [
            suggestion("5.1.2", "5.1.13"),
            suggestion("4.2.16", "4.2.25"),
        ];

        let groups: Vec<String> = super::group_fixes_by_package(&suggestions)
            .iter()
            .map(|((name, current), fixes)| format!("{name} {current} x{}", fixes.len()))
            .collect();
        assert_eq!(groups, ["django 4.2.16 x1", "django 5.1.2 x1"]);
    }

    #[test]
    fn test_audit_summary() {
        let report = create_test_report();
        let summary = report.summary();
        assert_eq!(summary.total_packages_scanned, 10);
        assert_eq!(summary.vulnerable_packages, 1);
        assert_eq!(summary.total_vulnerabilities, 1);
        assert_eq!(summary.fixable_vulnerabilities, 1);
        assert_eq!(summary.unfixable_vulnerabilities, 0);
    }
}

/// Fix suggestions grouped per pinned package version. A lock can pin one package at
/// several versions, and each of them needs its own upgrade target.
pub(crate) fn group_fixes_by_package(
    fix_suggestions: &[FixSuggestion],
) -> BTreeMap<(String, crate::types::Version), Vec<&FixSuggestion>> {
    let mut package_fixes: BTreeMap<_, Vec<&FixSuggestion>> = BTreeMap::new();
    for suggestion in fix_suggestions {
        package_fixes
            .entry((
                suggestion.package_name.to_string(),
                suggestion.current_version.clone(),
            ))
            .or_default()
            .push(suggestion);
    }
    for fixes in package_fixes.values_mut() {
        fixes.sort_by(|a, b| {
            a.suggested_version
                .partial_cmp(&b.suggested_version)
                .unwrap_or(std::cmp::Ordering::Equal)
        });
    }
    package_fixes
}
