// SPDX-License-Identifier: MIT

use super::model::AuditReport;
use super::styles::{maintenance_icon, severity_icon, MALWARE_ICON};
use crate::vulnerability::database::Severity;
use std::fmt::Write;
use tabled::{builder::Builder, settings::Style};

pub(crate) fn generate_markdown_report(
    report: &AuditReport,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut output = String::new();
    let summary = report.summary();

    writeln!(output, "# 🛡️ pysentry report")?;
    writeln!(output)?;

    writeln!(output, "## 📊 Scan Summary")?;
    writeln!(output)?;
    writeln!(
        output,
        "- **Scanned:** {} packages",
        summary.total_packages_scanned
    )?;
    writeln!(
        output,
        "- **Vulnerable:** {} packages",
        summary.vulnerable_packages
    )?;
    writeln!(
        output,
        "- **Vulnerabilities:** {}",
        summary.total_vulnerabilities
    )?;
    writeln!(output)?;

    if !report.failed_sources.is_empty() {
        writeln!(
            output,
            "> ⚠️ **Partial scan:** source(s) failed to fetch: {}. Findings may be incomplete.",
            report.failed_sources.join(", ")
        )?;
        writeln!(output)?;
    }

    if !report.matches.is_empty() {
        writeln!(output, "## 🚨 Severity Breakdown")?;
        writeln!(output)?;
        if summary.malware > 0 {
            writeln!(output, "- {MALWARE_ICON} **MALWARE:** {}", summary.malware)?;
        }
        for severity in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Unknown,
        ] {
            if let Some(count) = summary.severity_counts.get(&severity) {
                let icon = severity_icon(&severity);
                writeln!(output, "- {icon} **{severity}:** {count}")?;
            }
        }
        writeln!(output)?;
    }

    if report.fix_analysis.total_matches > 0 {
        writeln!(output, "## 🔧 Fix Analysis")?;
        writeln!(output)?;
        writeln!(output, "- **Fixable:** {}", report.fix_analysis.fixable)?;
        writeln!(output, "- **Unfixable:** {}", report.fix_analysis.unfixable)?;
        writeln!(output)?;
    }

    let suppressed = report
        .matches
        .iter()
        .filter(|m| m.suppressed.is_some())
        .count();
    if suppressed > 0 {
        writeln!(
            output,
            "🔕 **{} suppressed by policy** (reported, excluded from the exit condition)",
            count_noun(suppressed, "finding", "findings")
        )?;
        writeln!(output)?;
    }

    if let Some(fail_summary) = &report.fail_summary {
        writeln!(
            output,
            "❌ **{} — exit non-zero**",
            fail_summary.reason('`')
        )?;
        writeln!(output)?;
    }

    write_malware_records(&mut output, report)?;

    if !report.warnings.is_empty() {
        writeln!(output, "## ⚠️ Warnings")?;
        writeln!(output)?;
        for warning in &report.warnings {
            writeln!(output, "- {warning}")?;
        }
        writeln!(output)?;
    }

    if !report.matches.is_empty() {
        writeln!(output, "## 🐛 Vulnerabilities Found")?;
        writeln!(output)?;

        for (i, m) in report.matches_for_display().enumerate() {
            let icon = if m.vulnerability.is_malware() {
                MALWARE_ICON
            } else {
                severity_icon(&m.vulnerability.severity)
            };

            let source_tag = if let Some(source) = &m.vulnerability.source {
                format!(" *[source: {source}]*")
            } else {
                String::new()
            };

            let withdrawn_tag = if m.vulnerability.withdrawn.is_some() {
                " ⚠️ **WITHDRAWN**"
            } else {
                ""
            };

            let suppressed_tag = if m.suppressed.is_some() {
                " *(suppressed)*"
            } else {
                ""
            };

            writeln!(
                output,
                "### {}. {} `{}`{}{}{}",
                i + 1,
                icon,
                m.vulnerability.id,
                withdrawn_tag,
                suppressed_tag,
                source_tag
            )?;
            writeln!(output)?;

            writeln!(
                output,
                "- **Package:** `{}` v`{}`",
                m.package_name, m.installed_version
            )?;
            let dep_type = if m.is_direct {
                "direct".to_string()
            } else {
                format!(
                    "transitive{}",
                    crate::output::model::via_suffix(report.roots_of(&m.package_name))
                )
            };
            writeln!(output, "- **Dependency:** {dep_type}")?;
            writeln!(
                output,
                "- **Severity:** {}",
                m.vulnerability.severity_label()
            )?;

            if let Some(cvss) = m.vulnerability.cvss_score {
                let version_tag = m
                    .vulnerability
                    .cvss_version
                    .map(|v| format!(" (v{v})"))
                    .unwrap_or_default();
                writeln!(output, "- **CVSS Score:** {cvss:.1}{version_tag}")?;
            }

            if let Some(withdrawn_date) = &m.vulnerability.withdrawn {
                writeln!(
                    output,
                    "- **⚠️ Withdrawn:** {}",
                    withdrawn_date.format("%Y-%m-%d")
                )?;
            }

            writeln!(output, "- **Summary:** {}", m.vulnerability.summary)?;

            if let Some(description) = &m.vulnerability.description {
                writeln!(output, "- **Description:**")?;
                writeln!(output, "~~~")?;
                writeln!(output, "{description}")?;
                writeln!(output, "~~~")?;
            }

            if !m.vulnerability.fixed_versions.is_empty() {
                let fixed_versions = m
                    .vulnerability
                    .fixed_versions
                    .iter()
                    .map(|v| format!("`{v}`"))
                    .collect::<Vec<_>>()
                    .join(", ");
                writeln!(output, "- **Fixed in:** {fixed_versions}")?;
            }

            if !m.vulnerability.references.is_empty() {
                writeln!(output, "- **References:**")?;
                for ref_url in &m.vulnerability.references {
                    if ref_url.starts_with("http") {
                        writeln!(output, "  - <{ref_url}>")?;
                    } else {
                        writeln!(output, "  - {ref_url}")?;
                    }
                }
            }

            writeln!(output)?;
        }
    } else if summary.total_packages_scanned == 0 {
        writeln!(
            output,
            "## ⚠️ Nothing was checked: no packages were scanned"
        )?;
        writeln!(output)?;
    } else {
        writeln!(output, "## ✅ No vulnerabilities found!")?;
        writeln!(output)?;
    }

    // Maintenance issues section (PEP 792)
    if !report.maintenance_issues.is_empty() {
        writeln!(output, "## 🔧 Maintenance Issues (PEP 792)")?;
        writeln!(output)?;

        let maint_summary = report.maintenance_summary();
        writeln!(
            output,
            "**Summary:** {} issues found ({} archived, {} deprecated, {} quarantined)",
            maint_summary.total_issues,
            maint_summary.archived_count,
            maint_summary.deprecated_count,
            maint_summary.quarantined_count
        )?;
        writeln!(output)?;

        for (i, issue) in report.maintenance_issues.iter().enumerate() {
            let icon = maintenance_icon(&issue.issue_type);
            let status = issue.issue_type.to_string();

            let dep_type = if issue.is_direct {
                "direct".to_string()
            } else {
                format!(
                    "transitive{}",
                    crate::output::model::via_suffix(report.roots_of(&issue.package_name))
                )
            };

            writeln!(
                output,
                "### {}. {} **{}** `{}`",
                i + 1,
                icon,
                status,
                issue.package_name
            )?;
            writeln!(output)?;
            writeln!(
                output,
                "- **Package:** `{}` v`{}`",
                issue.package_name, issue.installed_version
            )?;
            writeln!(output, "- **Type:** {}", dep_type)?;
            if let Some(reason) = &issue.reason {
                writeln!(output, "- **Reason:** {}", reason)?;
            }
            writeln!(output)?;
        }
    }

    if !report.fix_analysis.fix_suggestions.is_empty() {
        writeln!(output, "## 💡 Fix Suggestions")?;
        writeln!(output)?;

        let package_fixes =
            super::model::group_fixes_by_package(&report.fix_analysis.fix_suggestions);

        let mut builder = Builder::new();
        builder.push_record(["Package", "Fix", "Vulnerabilities"]);
        for ((package, _), fixes) in &package_fixes {
            let (fix_str, count_str) = if fixes.len() == 1 {
                let Some(fix) = fixes.first() else {
                    continue;
                };
                (
                    format!("{} → {}", fix.current_version, fix.suggested_version),
                    "1 vulnerability".to_string(),
                )
            } else {
                let Some(best) = fixes.last() else {
                    continue;
                };
                (
                    format!("{} → {}", best.current_version, best.suggested_version),
                    format!("fixes {} vulnerabilities", fixes.len()),
                )
            };
            builder.push_record([package.as_str(), &fix_str, &count_str]);
        }
        let table = builder.build().with(Style::markdown()).to_string();
        writeln!(output, "{table}")?;
        writeln!(output)?;
    }

    writeln!(output, "---")?;
    writeln!(
        output,
        "*Scan completed at {}*",
        report.scan_time.format("%Y-%m-%d %H:%M:%S UTC")
    )?;

    Ok(output)
}

/// "{n} {singular}" for n == 1, else "{n} {plural}".
fn count_noun(n: usize, singular: &str, plural: &str) -> String {
    format!("{n} {}", if n == 1 { singular } else { plural })
}

fn write_malware_records(output: &mut String, report: &AuditReport) -> std::fmt::Result {
    let records = report.malware_records();
    if records.is_empty() {
        return Ok(());
    }
    for (package, version, url) in records {
        writeln!(
            output,
            "- {MALWARE_ICON} **MALWARE:** `{package}` {version} — {url}"
        )?;
    }
    writeln!(output)
}

/// A compact markdown summary for CI surfaces (e.g. a GitHub Actions step summary): the scan
/// counts, policy/partial state, and a single findings table — no per-finding descriptions.
/// The verbose per-finding view stays in [`generate_markdown_report`] and the SARIF upload.
pub(crate) fn generate_markdown_summary(
    report: &AuditReport,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut output = String::new();
    let summary = report.summary();

    writeln!(output, "## 🛡️ PySentry")?;
    writeln!(output)?;
    writeln!(
        output,
        "**{}** scanned • **{}** vulnerable • **{}** found",
        count_noun(summary.total_packages_scanned, "package", "packages"),
        summary.vulnerable_packages,
        count_noun(
            summary.total_vulnerabilities,
            "vulnerability",
            "vulnerabilities"
        ),
    )?;
    writeln!(output)?;

    if !report.matches.is_empty() {
        let levels = [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Unknown,
        ]
        .iter()
        .filter_map(|s| {
            summary
                .severity_counts
                .get(s)
                .map(|c| format!("{} {} {}", severity_icon(s), c, s))
        });
        let malware =
            (summary.malware > 0).then(|| format!("{MALWARE_ICON} {} MALWARE", summary.malware));
        let breakdown = malware
            .into_iter()
            .chain(levels)
            .collect::<Vec<_>>()
            .join(" · ");
        writeln!(output, "{breakdown}")?;
        writeln!(output)?;
    }

    if report.fix_analysis.total_matches > 0 {
        writeln!(
            output,
            "🔧 {} fixable · {} unfixable",
            report.fix_analysis.fixable, report.fix_analysis.unfixable
        )?;
        writeln!(output)?;
    }

    let suppressed = report
        .matches
        .iter()
        .filter(|m| m.suppressed.is_some())
        .count();
    if suppressed > 0 {
        writeln!(
            output,
            "🔕 {} suppressed by policy (reported, excluded from the exit condition)",
            count_noun(suppressed, "finding", "findings")
        )?;
        writeln!(output)?;
    }

    if let Some(fail_summary) = &report.fail_summary {
        writeln!(
            output,
            "❌ **{} — exit non-zero**",
            fail_summary.reason('`')
        )?;
        writeln!(output)?;
    }

    write_malware_records(&mut output, report)?;

    if !report.failed_sources.is_empty() {
        writeln!(
            output,
            "> ⚠️ **Partial scan:** source(s) failed to fetch: {}. Findings may be incomplete.",
            report.failed_sources.join(", ")
        )?;
        writeln!(output)?;
    }

    if report.matches.is_empty() && summary.total_packages_scanned == 0 {
        writeln!(output, "⚠️ Nothing was checked: no packages were scanned.")?;
        writeln!(output)?;
    } else if report.matches.is_empty() {
        writeln!(output, "✅ No vulnerabilities found.")?;
        writeln!(output)?;
    } else {
        let mut builder = Builder::new();
        builder.push_record(["ID", "Package", "Version", "Severity", "Type", "Fix"]);
        for m in report.matches_for_display() {
            let id = if m.suppressed.is_some() {
                format!("{} _(suppressed)_", m.vulnerability.id)
            } else {
                m.vulnerability.id.clone()
            };
            let dep_type = if m.is_direct {
                "direct".to_string()
            } else {
                format!(
                    "transitive{}",
                    crate::output::model::via_suffix(report.roots_of(&m.package_name))
                )
            };
            let fix = if m.vulnerability.fixed_versions.is_empty() {
                "—".to_string()
            } else {
                match crate::output::model::minimal_safe_upgrade(
                    &m.vulnerability.fixed_versions,
                    &m.installed_version,
                ) {
                    Some(v) => format!("→ {v}"),
                    None => "other release line".to_string(),
                }
            };
            builder.push_record([
                id,
                m.package_name.to_string(),
                format!("v{}", m.installed_version),
                m.vulnerability.severity_label(),
                dep_type,
                fix,
            ]);
        }
        let table = builder.build().with(Style::markdown()).to_string();
        writeln!(output, "{table}")?;
        writeln!(output)?;
    }

    if report.has_maintenance_issues() {
        let maint = report.maintenance_summary();
        writeln!(
            output,
            "🔧 **Maintenance:** {} ({} archived, {} deprecated, {} quarantined)",
            count_noun(maint.total_issues, "issue", "issues"),
            maint.archived_count,
            maint.deprecated_count,
            maint.quarantined_count
        )?;
        writeln!(output)?;
    }

    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::output::model::test_helpers::{
        create_test_report, create_test_report_with_extras, create_test_report_with_multiple_fixes,
        create_test_report_without_findings,
    };
    use crate::output::model::FailSummary;

    #[test]
    fn test_markdown_report_generation() {
        let report = create_test_report();
        let output = generate_markdown_report(&report).unwrap();

        assert!(output.contains("# 🛡️ pysentry report"));
        assert!(output.contains("## 📊 Scan Summary"));
        assert!(output.contains("- **Scanned:** 10 packages"));
        assert!(output.contains("### 1. 🟠 `GHSA-test-1234`"));
        assert!(output.contains("- **Package:** `test-package`"));
        // Dependency type must appear (test data is_direct = true)
        assert!(output.contains("- **Dependency:** direct"));
        assert!(output.contains("- **Severity:** HIGH"));
        // CVSS score without version tag (test data cvss_version = None)
        assert!(output.contains("- **CVSS Score:** 7.5"));
        assert!(output.contains("- **Description:**"));
        assert!(output.contains("~~~"));
        assert!(output.contains("A test vulnerability for unit testing"));
        assert!(output.contains("*Scan completed at"));
    }

    #[test]
    fn test_markdown_scan_of_zero_packages_is_not_reported_as_clean() {
        let report = create_test_report_without_findings(0);
        for output in [
            generate_markdown_report(&report).unwrap(),
            generate_markdown_summary(&report).unwrap(),
        ] {
            assert!(!output.contains("No vulnerabilities found"), "{output}");
            assert!(!output.contains('✅'), "{output}");
            assert!(output.contains("⚠️ Nothing was checked"), "{output}");
        }
    }

    #[test]
    fn test_markdown_scan_with_packages_and_no_findings_keeps_the_clean_line() {
        let report = create_test_report_without_findings(1);
        assert!(generate_markdown_report(&report)
            .unwrap()
            .contains("\n## ✅ No vulnerabilities found!\n\n"));
        assert!(generate_markdown_summary(&report)
            .unwrap()
            .contains("\n✅ No vulnerabilities found.\n\n"));
    }

    #[test]
    fn test_markdown_report_surfaces_failing_and_suppressed() {
        use crate::vulnerability::database::SuppressionReason;
        let mut report = create_test_report().with_fail_summary(Some(FailSummary {
            at_threshold: 2,
            unknown: 3,
            malware: 1,
            threshold: "high".to_string(),
        }));
        report.matches.first_mut().unwrap().suppressed = Some(SuppressionReason::IgnoredPackage);
        let output = generate_markdown_report(&report).unwrap();

        assert!(
            output.contains("2 findings at or above `high`, 3 with unknown severity, 1 malware"),
            "output: {output}"
        );
        assert!(
            output.contains("1 finding suppressed by policy"),
            "output: {output}"
        );
    }

    #[test]
    fn test_markdown_summary_is_compact_table_no_descriptions() {
        let report = create_test_report();
        let output = generate_markdown_summary(&report).unwrap();

        // Compact: a findings table with the finding, but no per-finding prose/descriptions.
        assert!(output.contains("## 🛡️ PySentry"));
        assert!(
            output.contains("| ID "),
            "expected a markdown table header: {output}"
        );
        assert!(output.contains("GHSA-test-1234"));
        assert!(output.contains("test-package"));
        assert!(
            !output.contains("A test vulnerability for unit testing"),
            "summary must not embed descriptions: {output}"
        );
        assert!(!output.contains("~~~"));
        // Pluralization: one vulnerable package / one vulnerability.
        assert!(
            output.contains("**1 vulnerability** found"),
            "output: {output}"
        );
    }

    #[test]
    fn test_markdown_summary_surfaces_failing_and_suppressed_state() {
        use crate::vulnerability::database::SuppressionReason;
        let mut report = create_test_report().with_fail_summary(Some(FailSummary {
            at_threshold: 2,
            unknown: 3,
            malware: 1,
            threshold: "high".to_string(),
        }));
        report.matches.first_mut().unwrap().suppressed = Some(SuppressionReason::IgnoredPackage);
        let output = generate_markdown_summary(&report).unwrap();

        assert!(
            output.contains("2 findings at or above `high`, 3 with unknown severity, 1 malware"),
            "output: {output}"
        );
        assert!(
            output.contains("1 finding suppressed by policy"),
            "output: {output}"
        );
        assert!(output.contains("_(suppressed)_"), "output: {output}");
    }

    #[test]
    fn test_markdown_transitive_and_cvss_version() {
        let report = create_test_report_with_extras();
        let output = generate_markdown_report(&report).unwrap();

        // Both dependency type labels must appear
        assert!(output.contains("- **Dependency:** direct"));
        assert!(output.contains("- **Dependency:** transitive"));

        // Transitive dep has cvss_version: Some(3) → version tag must appear
        assert!(output.contains("- **CVSS Score:** 5.5 (v3)"));

        // Direct dep has cvss_version: None → plain score, no version tag
        assert!(output.contains("- **CVSS Score:** 7.5"));
        assert!(!output.contains("- **CVSS Score:** 7.5 (v"));
    }

    #[test]
    fn test_markdown_maintenance_section() {
        let report = create_test_report_with_extras();
        let output = generate_markdown_report(&report).unwrap();

        assert!(output.contains("## 🔧 Maintenance Issues (PEP 792)"));
        assert!(output.contains("old-lib"));
        assert!(output.contains("Use new-lib instead"));
        // Maintenance issue is_direct = true → "direct" label
        assert!(output.contains("- **Type:** direct"));
    }

    #[test]
    fn test_markdown_suppression_and_partial() {
        use crate::vulnerability::database::SuppressionReason;
        let mut report = create_test_report();
        report.matches.first_mut().unwrap().suppressed = Some(SuppressionReason::IgnoredPackage);
        let report = report.with_failed_sources(vec!["osv".to_string()]);

        let output = generate_markdown_report(&report).unwrap();

        // Suppressed finding kept and tagged.
        assert!(output.contains("GHSA-test-1234"));
        assert!(output.contains("*(suppressed)*"));
        // Partial-scan callout naming the failed source.
        assert!(output.contains("Partial scan"));
        assert!(output.contains("osv"));
    }

    #[test]
    fn test_markdown_lists_suppressed_findings_after_active_ones() {
        use crate::vulnerability::database::SuppressionReason;
        // `matches` holds the HIGH finding first, as the matcher sorts it.
        let mut report = create_test_report_with_extras();
        report.matches.first_mut().unwrap().suppressed = Some(SuppressionReason::IgnoredId);

        let full = generate_markdown_report(&report).unwrap();
        assert!(full.contains("### 1. 🟡 `GHSA-trans-5678`"), "{full}");
        assert!(
            full.contains("### 2. 🟠 `GHSA-test-1234` *(suppressed)*"),
            "{full}"
        );

        let summary = generate_markdown_summary(&report).unwrap();
        assert!(
            summary.find("GHSA-trans-5678").unwrap() < summary.find("GHSA-test-1234").unwrap(),
            "{summary}"
        );
    }

    #[test]
    fn test_markdown_fix_suggestions_table() {
        let report = create_test_report_with_multiple_fixes();
        let output = generate_markdown_report(&report).unwrap();

        assert!(output.contains("## 💡 Fix Suggestions"));
        // Consolidated columns (no per-CVE rows)
        assert!(output.contains("| Package"));
        assert!(output.contains("| Fix"));
        assert!(output.contains("| Vulnerabilities"));
        // flask row: max version (3.0.0) shown with count annotation
        assert!(output.contains("flask"));
        assert!(output.contains("2.3.1 → 3.0.0"));
        assert!(output.contains("fixes 2 vulnerabilities"));
        // requests row: single CVE, plain count
        assert!(output.contains("requests"));
        assert!(output.contains("2.28.0 → 2.31.0"));
        assert!(output.contains("1 vulnerability"));
        // Table header separator row starts with |---
        assert!(output.contains("|---"));
        // CVE IDs are NOT shown in the consolidated view
        assert!(!output.contains("CVE-2023-001"));
        assert!(!output.contains("CVE-2023-002"));
        assert!(!output.contains("GHSA-j8r2-6x86-q33q"));
    }
}
