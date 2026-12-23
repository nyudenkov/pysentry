// SPDX-License-Identifier: MIT

use super::model::{AuditReport, DetailLevel, DisplayMode};
use super::styles::{get_terminal_width, OutputStyles};
use crate::vulnerability::database::Severity;
use crate::vulnerability::matcher::FixSuggestion;
use owo_colors::OwoColorize;
use std::fmt::Write;
use tabled::{builder::Builder, settings::Style};

/// Returns (from → to version string, fix count) for a sorted group.
/// Returns None only if `fixes` is unexpectedly empty (defensive guard).
fn fix_version_summary(fixes: &[&FixSuggestion]) -> Option<(String, usize)> {
    let best = fixes.last()?;
    Some((
        format!("{} → {}", best.current_version, best.suggested_version),
        fixes.len(),
    ))
}

/// Space left for the free-text "Type" column after the rigid columns take their natural
/// width: terminal minus the fixed columns minus rounded-border overhead (one border per
/// column boundary plus two padding spaces per column = `3n + 1`). Floored at the width of
/// "transitive" so the grid is never wider than it was before the "(via …)" suffix existed.
fn type_column_budget(
    terminal_width: usize,
    fixed_columns_width: usize,
    num_columns: usize,
) -> usize {
    let border_overhead = 3 * num_columns + 1;
    terminal_width
        .saturating_sub(fixed_columns_width + border_overhead)
        .max("transitive".len())
}

/// " (SUPPRESSED)" tag for a policy-suppressed finding, or "" when not suppressed. Unstyled:
/// `style_finding` dims the whole line it sits in.
/// Its width is `SUPPRESSED_TAG_WIDTH` (needed by the grid column-width calc).
const SUPPRESSED_TAG: &str = " (SUPPRESSED)";
const SUPPRESSED_TAG_WIDTH: usize = SUPPRESSED_TAG.len();

fn suppressed_tag(m: &crate::vulnerability::database::VulnerabilityMatch) -> &'static str {
    if m.suppressed.is_some() {
        SUPPRESSED_TAG
    } else {
        ""
    }
}

/// Renders one piece of a finding's line. A suppressed finding is rendered without styles and
/// then dimmed as a whole, so its ID, package and severity colors are replaced, not layered.
fn style_finding(
    m: &crate::vulnerability::database::VulnerabilityMatch,
    styles: &OutputStyles,
    render: impl Fn(&OutputStyles) -> String,
) -> String {
    if m.suppressed.is_some() {
        render(&OutputStyles::default())
            .style(styles.dimmed)
            .to_string()
    } else {
        render(styles)
    }
}

/// "`{n}` `{singular}`" for n == 1, else "`{n}` `{plural}`". Keeps summary lines from printing
/// "1 vulnerabilities".
fn count_noun(n: usize, singular: &str, plural: &str) -> String {
    format!("{n} {}", if n == 1 { singular } else { plural })
}

/// The direct/transitive dependency-type label with the `(via …)` and `@ script` suffixes.
/// `bracketed` wraps it for the detailed listing (`[direct]`, `[transitive] (via …)`); plain
/// form (`direct`, `transitive (via …)`) is used by the compact table/text arms.
fn dep_type_label(
    m: &crate::vulnerability::database::VulnerabilityMatch,
    report: &AuditReport,
    bracketed: bool,
) -> String {
    let script = crate::output::model::script_source_suffix(m.source_file.as_deref());
    if m.is_direct {
        if bracketed {
            format!("[direct{script}]")
        } else {
            format!("direct{script}")
        }
    } else {
        let via = crate::output::model::via_suffix(report.roots_of(&m.package_name));
        if bracketed {
            format!("[transitive]{via}{script}")
        } else {
            format!("transitive{via}{script}")
        }
    }
}

/// Truncate a cell's visible text to `budget` characters, appending '…' when cut. Keeps the
/// variable-length Type cell from forcing the whole grid table past the terminal width.
fn truncate_cell(text: &str, budget: usize) -> String {
    if text.chars().count() <= budget {
        return text.to_string();
    }
    let mut out: String = text.chars().take(budget.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub(crate) fn generate_human_report(
    report: &AuditReport,
    detail_level: DetailLevel,
    display_mode: DisplayMode,
    styles: &OutputStyles,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut output = String::new();
    let summary = report.summary();
    let is_detailed = detail_level == DetailLevel::Detailed;
    let use_table = !is_detailed && display_mode == DisplayMode::Table;

    if is_detailed {
        writeln!(output, "{}", "PYSENTRY SECURITY AUDIT".style(styles.header))?;
        writeln!(output, "=======================")?;
        writeln!(output)?;
    }

    writeln!(
        output,
        "{}: {} scanned • {} vulnerable • {} found",
        "SUMMARY".style(styles.header),
        count_noun(summary.total_packages_scanned, "package", "packages"),
        summary.vulnerable_packages,
        count_noun(
            summary.total_vulnerabilities,
            "vulnerability",
            "vulnerabilities"
        )
    )?;
    writeln!(output)?;

    if !report.matches.is_empty() {
        write!(output, "{}: ", "SEVERITY".style(styles.header))?;
        let mut first = true;
        if summary.malware > 0 {
            let text = format!("{} MALWARE", summary.malware);
            write!(output, " {}", text.style(styles.critical_bg))?;
            first = false;
        }
        for severity in [
            Severity::Critical,
            Severity::High,
            Severity::Medium,
            Severity::Low,
            Severity::Unknown,
        ] {
            if let Some(count) = summary.severity_counts.get(&severity) {
                if !first {
                    write!(output, "    ")?;
                }
                let text = format!("{count} {severity}");
                write!(output, " {}", text.style(*styles.severity(&severity)))?;
                first = false;
            }
        }
        writeln!(output)?;
        writeln!(output)?;
    }

    if report.fix_analysis.total_matches > 0 {
        if report.fix_analysis.fixable > 0 {
            writeln!(
                output,
                "{}: {} can be fixed by upgrading packages",
                "FIXABLE".style(styles.header),
                count_noun(
                    report.fix_analysis.fixable,
                    "vulnerability",
                    "vulnerabilities"
                )
                .style(styles.fix_suggestion)
            )?;
        }
        if report.fix_analysis.unfixable > 0 {
            writeln!(
                output,
                "{}: {} cannot be fixed",
                "UNFIXABLE".style(styles.header),
                count_noun(
                    report.fix_analysis.unfixable,
                    "vulnerability",
                    "vulnerabilities"
                )
            )?;
        }
        writeln!(output)?;
    }

    let suppressed_count = report
        .matches
        .iter()
        .filter(|m| m.suppressed.is_some())
        .count();
    if suppressed_count > 0 {
        writeln!(
            output,
            "{}: {} suppressed by policy (still reported, excluded from the exit condition)",
            "SUPPRESSED".style(styles.header),
            count_noun(suppressed_count, "finding", "findings")
        )?;
        writeln!(output)?;
    }

    if let Some(fail_summary) = &report.fail_summary {
        writeln!(
            output,
            "{}: {} — exit non-zero",
            "FAILING".style(styles.header),
            fail_summary.reason('\'')
        )?;
        writeln!(output)?;
    }

    let malware_records = report.malware_records();
    if !malware_records.is_empty() {
        for (package, version, url) in malware_records {
            writeln!(
                output,
                "{}: {} {version} — {url}",
                "MALWARE".style(styles.critical_bg),
                package.style(styles.package)
            )?;
        }
        writeln!(output)?;
    }

    if !report.failed_sources.is_empty() {
        writeln!(
            output,
            "{}: scan incomplete — source(s) failed to fetch: {}. Findings may be missing.",
            "PARTIAL SCAN".style(styles.header),
            report.failed_sources.join(", ")
        )?;
        writeln!(output)?;
    }

    if !report.warnings.is_empty() {
        writeln!(output, "{}", "WARNINGS".style(styles.header))?;
        for warning in &report.warnings {
            writeln!(output, "  {warning}")?;
        }
        writeln!(output)?;
    }

    if !report.matches.is_empty() {
        writeln!(output, "{}", "VULNERABILITIES".style(styles.header))?;

        if use_table {
            writeln!(output)?;
            let mut builder = Builder::new();
            builder.push_record(["ID", "Package", "Version", "Severity", "Type"]);

            // Only the free-text Type column flexes; the rigid columns keep their natural
            // width and the Type cell is truncated to whatever space is left, so a long
            // "(via …)" never widens the grid past the terminal.
            let mut id_w = "ID".chars().count();
            let mut pkg_w = "Package".chars().count();
            let mut ver_w = "Version".chars().count();
            let mut sev_w = "Severity".chars().count();
            for m in &report.matches {
                let id_len = m.vulnerability.id.chars().count()
                    + usize::from(m.vulnerability.withdrawn.is_some()) * " (WITHDRAWN)".len()
                    + usize::from(m.suppressed.is_some()) * SUPPRESSED_TAG_WIDTH;
                id_w = id_w.max(id_len);
                pkg_w = pkg_w.max(m.package_name.to_string().chars().count());
                ver_w = ver_w.max(format!("v{}", m.installed_version).chars().count());
                sev_w = sev_w.max(m.vulnerability.severity_label().chars().count());
            }
            let type_budget =
                type_column_budget(get_terminal_width(), id_w + pkg_w + ver_w + sev_w, 5);

            for m in report.matches_for_display() {
                let id_field = style_finding(m, styles, |styles| {
                    if m.vulnerability.withdrawn.is_some() {
                        format!(
                            "{} {}{}",
                            m.vulnerability.id.style(styles.vuln_id),
                            "(WITHDRAWN)".style(styles.withdrawn_tag),
                            suppressed_tag(m)
                        )
                    } else {
                        format!(
                            "{}{}",
                            m.vulnerability.id.style(styles.vuln_id),
                            suppressed_tag(m)
                        )
                    }
                });
                let dep_type = dep_type_label(m, report, false);
                builder.push_record([
                    id_field,
                    style_finding(m, styles, |styles| {
                        m.package_name.to_string().style(styles.package).to_string()
                    }),
                    style_finding(m, styles, |_| format!("v{}", m.installed_version)),
                    style_finding(m, styles, |styles| {
                        m.vulnerability
                            .severity_label()
                            .style(*styles.severity_label(&m.vulnerability))
                            .to_string()
                    }),
                    truncate_cell(&dep_type, type_budget)
                        .style(styles.dimmed)
                        .to_string(),
                ]);
            }
            let table = builder.build().with(Style::rounded()).to_string();
            writeln!(output, "{table}")?;
        } else if !is_detailed {
            writeln!(output)?;
            for m in report.matches_for_display() {
                let dep_type = dep_type_label(m, report, false);
                let line = style_finding(m, styles, |styles| {
                    let withdrawn_tag = if m.vulnerability.withdrawn.is_some() {
                        format!(" {}", "(WITHDRAWN)".style(styles.withdrawn_tag))
                    } else {
                        String::new()
                    };
                    format!(
                        "  {}{}{}  {} v{}  [{}] {}",
                        m.vulnerability.id.style(styles.vuln_id),
                        withdrawn_tag,
                        suppressed_tag(m),
                        m.package_name.to_string().style(styles.package),
                        m.installed_version,
                        m.vulnerability
                            .severity_label()
                            .style(*styles.severity_label(&m.vulnerability)),
                        dep_type.style(styles.dimmed)
                    )
                });
                writeln!(output, "{line}")?;
            }
            writeln!(output)?;
        } else {
            writeln!(output, "---------------")?;
            writeln!(output)?;

            for (i, m) in report.matches_for_display().enumerate() {
                let source_tag = if let Some(source) = &m.vulnerability.source {
                    format!(" [source: {source}]")
                } else {
                    String::new()
                };

                let dep_type = dep_type_label(m, report, true);

                let heading = style_finding(m, styles, |styles| {
                    let withdrawn_tag = if m.vulnerability.withdrawn.is_some() {
                        format!(" {}", "(WITHDRAWN)".style(styles.withdrawn_tag))
                    } else {
                        String::new()
                    };
                    format!(
                        " {}. {}{}{}  {} v{}  [{}] {}{}",
                        i + 1,
                        m.vulnerability.id.style(styles.vuln_id),
                        withdrawn_tag,
                        suppressed_tag(m),
                        m.package_name.to_string().style(styles.package),
                        m.installed_version,
                        m.vulnerability
                            .severity_label()
                            .style(*styles.severity_label(&m.vulnerability)),
                        dep_type.style(styles.dimmed),
                        source_tag
                    )
                });
                writeln!(output, "{heading}")?;

                writeln!(output, "    {}", m.vulnerability.summary)?;
                if let Some(description) = &m.vulnerability.description {
                    if description != &m.vulnerability.summary {
                        writeln!(output, "    {description}")?;
                    }
                }
                if let Some(cvss) = m.vulnerability.cvss_score {
                    let version_tag = m
                        .vulnerability
                        .cvss_version
                        .map(|v| format!(" (v{v})"))
                        .unwrap_or_default();
                    writeln!(output, "    CVSS: {cvss:.1}{version_tag}")?;
                }
                if !m.vulnerability.references.is_empty() {
                    writeln!(output, "    References:")?;
                    for ref_url in &m.vulnerability.references {
                        writeln!(output, "      {ref_url}")?;
                    }
                }

                if !m.vulnerability.fixed_versions.is_empty() {
                    // Multi-branch advisories record fixes on several release lines; recommend
                    // the smallest that actually moves the installed version forward. A pure
                    // backport list (all fixes ≤ installed) has no forward upgrade to offer.
                    match crate::output::model::minimal_safe_upgrade(
                        &m.vulnerability.fixed_versions,
                        &m.installed_version,
                    ) {
                        Some(fixed_version) => writeln!(
                            output,
                            "    {} {}",
                            "→ Fix:".style(styles.fix_arrow),
                            format!("Upgrade to {fixed_version}").style(styles.fix_suggestion)
                        )?,
                        None => writeln!(
                            output,
                            "    {} {}",
                            "→ Fix:".style(styles.fix_arrow),
                            "fix available on another release line".style(styles.fix_suggestion)
                        )?,
                    }
                }
                writeln!(output)?;
            }
        }
    } else if summary.total_packages_scanned == 0 {
        // Not a clean result: a lock the parser reads as empty ends up here too.
        writeln!(
            output,
            "{}: no packages were scanned",
            "NOTHING CHECKED".style(styles.header)
        )?;
    } else {
        writeln!(
            output,
            "{} No vulnerabilities found!",
            "✓".style(styles.success_check)
        )?;
    }

    if !report.fix_analysis.fix_suggestions.is_empty() {
        let package_fixes =
            super::model::group_fixes_by_package(&report.fix_analysis.fix_suggestions);

        if use_table {
            writeln!(output)?;
            writeln!(output, "{}", "FIX SUGGESTIONS".style(styles.header))?;
            let mut builder = Builder::new();
            builder.push_record(["Package", "Suggested Fix"]);
            for ((package, _), fixes) in &package_fixes {
                let Some((version_str, count)) = fix_version_summary(fixes) else {
                    continue;
                };
                let fix_text = if count == 1 {
                    version_str.style(styles.fix_suggestion).to_string()
                } else {
                    format!(
                        "{} (fixes {} vulnerabilities)",
                        version_str.style(styles.fix_suggestion),
                        count
                    )
                };
                builder.push_record([package.style(styles.package).to_string(), fix_text]);
            }
            let table = builder.build().with(Style::rounded()).to_string();
            writeln!(output, "{table}")?;
        } else if !is_detailed {
            writeln!(output)?;
            writeln!(output, "{}", "FIX SUGGESTIONS".style(styles.header))?;
            for ((package, _), fixes) in &package_fixes {
                let Some((version_str, count)) = fix_version_summary(fixes) else {
                    continue;
                };
                let version_info = if count == 1 {
                    version_str.style(styles.fix_suggestion).to_string()
                } else {
                    format!(
                        "{} (fixes {} vulnerabilities)",
                        version_str.style(styles.fix_suggestion),
                        count
                    )
                };
                writeln!(
                    output,
                    "  {}: {}",
                    package.style(styles.package),
                    version_info
                )?;
            }
        } else {
            writeln!(output, "{}", "FIX SUGGESTIONS".style(styles.header))?;
            writeln!(output, "---------------")?;
            for ((package, _), fixes) in &package_fixes {
                let Some((version_str, count)) = fix_version_summary(fixes) else {
                    continue;
                };
                if count == 1 {
                    writeln!(
                        output,
                        "{}: {}",
                        package.style(styles.package),
                        version_str.style(styles.fix_suggestion)
                    )?;
                } else {
                    writeln!(
                        output,
                        "{}: {} (fixes {} vulnerabilities)",
                        package.style(styles.package),
                        version_str.style(styles.fix_suggestion),
                        count
                    )?;
                }
            }
            writeln!(output)?;
        }
    }

    // Maintenance issues section (PEP 792)
    if !report.maintenance_issues.is_empty() {
        if use_table {
            writeln!(output)?;
            writeln!(output, "{}", "MAINTENANCE".style(styles.header))?;
            let mut builder = Builder::new();
            builder.push_record(["Status", "Package", "Version", "Type"]);

            let mut status_w = "Status".chars().count();
            let mut pkg_w = "Package".chars().count();
            let mut ver_w = "Version".chars().count();
            for issue in &report.maintenance_issues {
                status_w = status_w.max(issue.issue_type.to_string().chars().count());
                pkg_w = pkg_w.max(issue.package_name.to_string().chars().count());
                ver_w = ver_w.max(format!("v{}", issue.installed_version).chars().count());
            }
            let type_budget = type_column_budget(get_terminal_width(), status_w + pkg_w + ver_w, 4);

            for issue in &report.maintenance_issues {
                let status_text = issue.issue_type.to_string();
                let dep_type = if issue.is_direct {
                    "direct".to_string()
                } else {
                    format!(
                        "transitive{}",
                        crate::output::model::via_suffix(report.roots_of(&issue.package_name))
                    )
                };
                builder.push_record([
                    status_text
                        .style(*styles.maintenance(&issue.issue_type))
                        .to_string(),
                    issue
                        .package_name
                        .to_string()
                        .style(styles.package)
                        .to_string(),
                    format!("v{}", issue.installed_version),
                    truncate_cell(&dep_type, type_budget)
                        .style(styles.dimmed)
                        .to_string(),
                ]);
            }
            let table = builder.build().with(Style::rounded()).to_string();
            writeln!(output, "{table}")?;
        } else if !is_detailed {
            writeln!(output)?;
            writeln!(output, "{}", "MAINTENANCE".style(styles.header))?;
            for issue in &report.maintenance_issues {
                let status_text = issue.issue_type.to_string();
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
                    "  {}  {} v{}  {}",
                    status_text.style(*styles.maintenance(&issue.issue_type)),
                    issue.package_name.to_string().style(styles.package),
                    issue.installed_version,
                    dep_type.style(styles.dimmed)
                )?;
            }
        } else {
            writeln!(output)?;
            writeln!(
                output,
                "{}",
                "MAINTENANCE ISSUES (PEP 792)".style(styles.header)
            )?;
            writeln!(output, "----------------------------")?;
            writeln!(output)?;

            let maint_summary = report.maintenance_summary();
            writeln!(
                output,
                "{}: {} issues found ({} archived, {} deprecated, {} quarantined)",
                "SUMMARY".style(styles.header),
                maint_summary.total_issues,
                maint_summary.archived_count,
                maint_summary.deprecated_count,
                maint_summary.quarantined_count
            )?;
            writeln!(output)?;

            for (i, issue) in report.maintenance_issues.iter().enumerate() {
                let status_text = issue.issue_type.to_string();
                let status_tag = status_text.style(*styles.maintenance(&issue.issue_type));

                let dep_type = if issue.is_direct {
                    "[direct]".to_string()
                } else {
                    format!(
                        "[transitive]{}",
                        crate::output::model::via_suffix(report.roots_of(&issue.package_name))
                    )
                };

                write!(
                    output,
                    " {}. {}  {} v{}  {}",
                    i + 1,
                    status_tag,
                    issue.package_name.to_string().style(styles.package),
                    issue.installed_version,
                    dep_type.style(styles.dimmed)
                )?;

                if let Some(reason) = &issue.reason {
                    writeln!(output, " - {}", reason)?;
                } else {
                    writeln!(output)?;
                }
            }
            writeln!(output)?;
        }
    }

    if !is_detailed {
        let has_findings = !report.matches.is_empty() || !report.maintenance_issues.is_empty();
        if has_findings {
            writeln!(output, "Run pysentry --detailed for full descriptions")?;
        }
    } else {
        // Clean footer
        writeln!(
            output,
            "Scan completed {}",
            report
                .scan_time
                .format("%Y-%m-%d %H:%M:%S UTC")
                .to_string()
                .style(styles.dimmed)
        )?;
    }

    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::maintenance::{MaintenanceIssue, MaintenanceIssueType};
    use crate::output::model::test_helpers::{
        create_test_report, create_test_report_with_extras, create_test_report_without_findings,
    };
    use crate::parsers::DependencyStats;
    use crate::types::{PackageName, Version};
    use crate::vulnerability::matcher::{DatabaseStats, FixAnalysis, FixSuggestion};
    use std::collections::HashMap;
    use std::str::FromStr;

    fn max_line_width(s: &str) -> usize {
        s.lines().map(|l| l.chars().count()).max().unwrap_or(0)
    }

    /// Pins the `3n + 1` border-overhead constant in `type_column_budget` against what
    /// `tabled` actually renders for a rounded table. If tabled's spacing ever changes,
    /// this fails and the budget math must follow — otherwise the table silently overflows.
    #[test]
    fn rounded_table_overhead_matches_formula() {
        for num_columns in [2usize, 4, 5] {
            let mut builder = Builder::new();
            // Each column holds a fixed-width 5-char cell so total content width is known.
            let row: Vec<String> = (0..num_columns).map(|_| "xxxxx".to_string()).collect();
            builder.push_record(row.clone());
            builder.push_record(row);
            let table = builder.build().with(Style::rounded()).to_string();

            let content_width = num_columns * 5;
            let expected = content_width + (3 * num_columns + 1);
            assert_eq!(
                max_line_width(&table),
                expected,
                "rounded table with {num_columns} cols of width 5"
            );
        }
    }

    #[test]
    fn type_column_budget_fits_terminal_and_floors() {
        // Narrow terminal: budget is whatever's left after fixed columns + overhead.
        // 40 - (20 fixed) - (3*5+1=16) = 4, but floored at len("transitive") = 10.
        assert_eq!(type_column_budget(40, 20, 5), 10);
        // Roomy terminal: 120 - 20 - 16 = 84.
        assert_eq!(type_column_budget(120, 20, 5), 84);
        // Fixed columns already exceed the terminal: still floored, never panics.
        assert_eq!(type_column_budget(30, 100, 5), 10);
    }

    #[test]
    fn truncate_cell_adds_ellipsis_only_when_needed() {
        assert_eq!(truncate_cell("transitive", 10), "transitive");
        assert_eq!(
            truncate_cell("transitive (via fastapi)", 14),
            "transitive (v…"
        );
        assert_eq!(
            truncate_cell("transitive (via fastapi)", 14)
                .chars()
                .count(),
            14
        );
    }

    /// End-to-end: a transitive finding with a long via list, rendered in the grid table,
    /// keeps every line within the terminal width and leaves the rigid columns intact.
    #[test]
    fn table_stays_within_width_with_long_via() {
        let report = create_test_report_with_extras().with_transitive_roots(HashMap::from([(
            PackageName::new("transitive-package"),
            vec![
                PackageName::new("a-really-long-direct-dependency-name"),
                PackageName::new("another-long-one"),
            ],
        )]));
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        // No rendered line exceeds the terminal width (default 120 off-TTY).
        assert!(
            max_line_width(&output) <= get_terminal_width(),
            "table overflowed terminal:\n{output}"
        );
        // The rigid Severity column is never split mid-word.
        assert!(output.contains("MEDIUM"));
        assert!(!output.contains("MEDIU\n"));
    }

    #[test]
    fn test_human_report_generation() {
        let report = create_test_report();
        let output = generate_human_report(
            &report,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(output.contains("PYSENTRY SECURITY AUDIT"));
        assert!(output.contains("SUMMARY") && output.contains("10 packages scanned"));
        assert!(output.contains("1 vulnerable • 1 vulnerability found"));
        assert!(output.contains("GHSA-test-1234"));
        assert!(output.contains("test-package"));
        assert!(output.contains("VULNERABILITIES"));
        assert!(output.contains("HIGH"));
        // Dependency type tag must appear on every vulnerability entry
        assert!(output.contains("[direct]"));
    }

    #[test]
    fn test_empty_report() {
        let dependency_stats = DependencyStats {
            total_packages: 5,
            direct_packages: 5,
            transitive_packages: 0,
            by_source: HashMap::new(),
        };

        let database_stats = DatabaseStats {
            total_vulnerabilities: 0,
            total_packages: 0,
            severity_counts: HashMap::new(),
            packages_with_most_vulns: vec![],
        };

        let fix_analysis = FixAnalysis {
            total_matches: 0,
            fixable: 0,
            unfixable: 0,
            fix_suggestions: vec![],
        };

        let report = crate::output::model::AuditReport::new(
            dependency_stats,
            database_stats,
            vec![],
            fix_analysis,
            vec![],
            Vec::new(),
        );

        assert!(!report.has_vulnerabilities());

        let output = generate_human_report(
            &report,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();
        assert!(output.contains("No vulnerabilities found"));
    }

    // A lock the parser reads as empty must not look like a clean project: this screen hid
    // unreadable pylock.toml files from v0.3.7 to v0.5.0.
    #[test]
    fn test_scan_of_zero_packages_is_not_reported_as_clean() {
        let report = create_test_report_without_findings(0);
        for (detail_level, display_mode) in [
            (DetailLevel::Compact, DisplayMode::Table),
            (DetailLevel::Compact, DisplayMode::Text),
            (DetailLevel::Detailed, DisplayMode::Table),
        ] {
            let output = generate_human_report(
                &report,
                detail_level,
                display_mode,
                &OutputStyles::colorized(),
            )
            .unwrap();
            assert!(!output.contains("No vulnerabilities found"), "{output}");
            assert!(!output.contains('✓'), "{output}");
            assert!(!output.contains("\x1b[32"), "green: {output}");
            assert!(output.contains("NOTHING CHECKED"), "{output}");
        }
    }

    #[test]
    fn test_scan_with_packages_and_no_findings_keeps_the_clean_line() {
        let output = generate_human_report(
            &create_test_report_without_findings(1),
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();
        assert_eq!(
            output,
            "SUMMARY: 1 package scanned • 0 vulnerable • 0 vulnerabilities found\n\n\
             ✓ No vulnerabilities found!\n"
        );
    }

    #[test]
    fn test_partial_scan_renders_failed_sources() {
        let report = crate::output::model::AuditReport::new(
            DependencyStats {
                total_packages: 1,
                direct_packages: 1,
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
        .with_failed_sources(vec!["osv".to_string()]);

        let output = generate_human_report(
            &report,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();
        assert!(output.contains("PARTIAL SCAN"), "output: {output}");
        assert!(output.contains("osv"), "output: {output}");
    }

    #[test]
    fn test_suppressed_finding_tagged_in_all_arms() {
        use crate::vulnerability::database::SuppressionReason;
        let mut report = create_test_report();
        report.matches.first_mut().unwrap().suppressed = Some(SuppressionReason::IgnoredPackage);

        for (detail, display) in [
            (DetailLevel::Compact, DisplayMode::Table),
            (DetailLevel::Compact, DisplayMode::Text),
            (DetailLevel::Detailed, DisplayMode::Text),
        ] {
            let output =
                generate_human_report(&report, detail, display, &OutputStyles::default()).unwrap();
            // Suppressed finding is still listed (never dropped) and marked.
            assert!(
                output.contains("SUPPRESSED"),
                "missing tag for {detail:?}/{display:?}: {output}"
            );
            assert!(
                output.contains("GHSA-test-1234"),
                "finding dropped for {detail:?}/{display:?}: {output}"
            );
        }
    }

    const LIST_ARMS: [(DetailLevel, DisplayMode); 3] = [
        (DetailLevel::Compact, DisplayMode::Table),
        (DetailLevel::Compact, DisplayMode::Text),
        (DetailLevel::Detailed, DisplayMode::Text),
    ];

    #[test]
    fn test_suppressed_findings_are_listed_after_active_ones() {
        use crate::vulnerability::database::SuppressionReason;
        // `matches` holds the HIGH finding first, as the matcher sorts it.
        let mut report = create_test_report_with_extras();
        report.matches.first_mut().unwrap().suppressed = Some(SuppressionReason::IgnoredId);

        for (detail, display) in LIST_ARMS {
            let output =
                generate_human_report(&report, detail, display, &OutputStyles::default()).unwrap();
            let active = output.find("GHSA-trans-5678").unwrap();
            let suppressed = output.find("GHSA-test-1234").unwrap();
            assert!(
                active < suppressed,
                "suppressed HIGH above active MEDIUM for {detail:?}/{display:?}: {output}"
            );
            if detail == DetailLevel::Detailed {
                assert!(output.contains(" 1. GHSA-trans-5678"), "{output}");
                assert!(output.contains(" 2. GHSA-test-1234"), "{output}");
            }
        }
    }

    /// Text inside and outside the dimmed spans of `line`.
    fn split_dimmed(line: &str) -> (String, String) {
        let mut inside = String::new();
        let mut parts = line.split("\x1b[2m");
        let mut outside = parts.next().unwrap().to_string();
        for part in parts {
            let (dimmed, rest) = part.split_once("\x1b[0m").unwrap();
            inside.push_str(dimmed);
            outside.push_str(rest);
        }
        (inside, outside)
    }

    #[test]
    fn test_suppressed_finding_line_is_dimmed_as_a_whole() {
        use crate::vulnerability::database::SuppressionReason;
        let styles = OutputStyles::colorized();

        for suppressed_id in ["GHSA-critical", "MAL-2026-0001"] {
            let mut report = create_test_report_with_extras();
            let first = report.matches.first_mut().unwrap();
            first.suppressed = Some(SuppressionReason::IgnoredId);
            first.vulnerability.id = suppressed_id.to_string();
            first.vulnerability.severity = Severity::Critical;
            first.vulnerability.withdrawn = Some(chrono::Utc::now());
            first.vulnerability.source = Some("osv".to_string());

            for (detail, display) in LIST_ARMS {
                let output = generate_human_report(&report, detail, display, &styles).unwrap();
                let line_with = |id: &str| output.lines().find(|line| line.contains(id)).unwrap();

                let (inside, outside) = split_dimmed(line_with(suppressed_id));
                assert!(
                    !inside.contains('\x1b'),
                    "styles left under the dimming for {detail:?}/{display:?}: {inside:?}"
                );
                assert!(
                    outside.chars().all(|c| c == ' ' || c == '│'),
                    "text outside the dimming for {detail:?}/{display:?}: {outside:?}"
                );

                // The active finding keeps its colors.
                let active = line_with("GHSA-trans-5678");
                assert!(active.contains(&"GHSA-trans-5678".style(styles.vuln_id).to_string()));
                assert!(active.contains(&"MEDIUM".style(styles.medium).to_string()));
                assert!(active.contains(&"transitive-package".style(styles.package).to_string()));

                // Only the heading is dimmed, not the text under it.
                if detail == DetailLevel::Detailed {
                    assert!(output.contains("\n    Direct vulnerability\n"), "{output}");
                }
            }
        }
    }

    #[test]
    fn test_compact_report_no_header_no_footer() {
        let report = create_test_report();
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(!output.contains("PYSENTRY SECURITY AUDIT"));
        assert!(!output.contains("Scan completed"));
    }

    #[test]
    fn test_compact_report_contains_summary() {
        let report = create_test_report();
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(output.contains("SUMMARY"));
        assert!(output.contains("10 packages scanned"));
        assert!(output.contains("1 vulnerable"));
    }

    #[test]
    fn test_compact_report_condensed_vulns() {
        let report = create_test_report();
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        // Vuln ID should be present
        assert!(output.contains("GHSA-test-1234"));
        // No description text
        assert!(!output.contains("Test vulnerability"));
        assert!(!output.contains("A test vulnerability"));
        // No fix arrow
        assert!(!output.contains("→ Fix:"));
        // No numbering
        assert!(!output.contains(" 1. "));
        // Dependency type appears in table (no brackets in tabled compact mode)
        assert!(output.contains("direct"));
        // Table structure is present
        assert!(output.contains("│"));
    }

    #[test]
    fn test_compact_report_no_fix_suggestions_when_empty() {
        let report = create_test_report();
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(!output.contains("FIX SUGGESTIONS"));
    }

    #[test]
    fn test_compact_report_fix_suggestions() {
        let mut report = create_test_report();
        report.fix_analysis.fix_suggestions = vec![FixSuggestion {
            package_name: PackageName::from_str("requests").unwrap(),
            current_version: Version::from_str("2.28.0").unwrap(),
            suggested_version: Version::from_str("2.31.0").unwrap(),
            vulnerability_id: "GHSA-j8r2-6x86-q33q".to_string(),
        }];

        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(output.contains("FIX SUGGESTIONS"));
        assert!(output.contains("requests"));
        assert!(output.contains("2.28.0"));
        assert!(output.contains("2.31.0"));
        // Compact mode: no underline dashes
        assert!(!output.contains("---------------"));
    }

    #[test]
    fn test_compact_report_hint_line() {
        let report = create_test_report();
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(output.contains("Run pysentry --detailed for full descriptions"));
    }

    #[test]
    fn test_compact_report_no_hint_when_clean() {
        let dependency_stats = DependencyStats {
            total_packages: 5,
            direct_packages: 5,
            transitive_packages: 0,
            by_source: HashMap::new(),
        };

        let database_stats = DatabaseStats {
            total_vulnerabilities: 0,
            total_packages: 0,
            severity_counts: HashMap::new(),
            packages_with_most_vulns: vec![],
        };

        let fix_analysis = FixAnalysis {
            total_matches: 0,
            fixable: 0,
            unfixable: 0,
            fix_suggestions: vec![],
        };

        let clean_report = crate::output::model::AuditReport::new(
            dependency_stats,
            database_stats,
            vec![],
            fix_analysis,
            vec![],
            Vec::new(),
        );

        let output = generate_human_report(
            &clean_report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(!output.contains("Run pysentry --detailed"));
    }

    #[test]
    fn test_compact_report_maintenance_summary() {
        let dependency_stats = DependencyStats {
            total_packages: 5,
            direct_packages: 3,
            transitive_packages: 2,
            by_source: HashMap::new(),
        };

        let database_stats = DatabaseStats {
            total_vulnerabilities: 0,
            total_packages: 0,
            severity_counts: HashMap::new(),
            packages_with_most_vulns: vec![],
        };

        let fix_analysis = FixAnalysis {
            total_matches: 0,
            fixable: 0,
            unfixable: 0,
            fix_suggestions: vec![],
        };

        let maintenance_issue = MaintenanceIssue::new(
            PackageName::from_str("old-package").unwrap(),
            Version::from_str("1.2.3").unwrap(),
            MaintenanceIssueType::Deprecated,
            Some("Use new-package instead".to_string()),
            true,
            Some("requirements.txt".to_string()),
        );

        let report = crate::output::model::AuditReport::new(
            dependency_stats,
            database_stats,
            vec![],
            fix_analysis,
            vec![],
            vec![maintenance_issue],
        );

        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        // Compact mode shows per-issue one-liners under MAINTENANCE header
        assert!(output.contains("MAINTENANCE"));
        assert!(output.contains("DEPRECATED"));
        assert!(output.contains("old-package"));

        // Full maintenance listing must NOT appear in compact mode
        assert!(!output.contains("MAINTENANCE ISSUES (PEP 792)"));

        // No numbered individual entries
        assert!(!output.contains(" 1. "));

        // Hint line appears because there are findings
        assert!(output.contains("Run pysentry --detailed"));
    }

    #[test]
    fn test_detailed_report_shows_full_description() {
        let report = create_test_report();
        let output = generate_human_report(
            &report,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        // Both summary and the distinct description text must appear
        assert!(output.contains("Test vulnerability"));
        assert!(output.contains("A test vulnerability for unit testing"));

        // Header and footer are not suppressed in detailed mode
        assert!(output.contains("PYSENTRY SECURITY AUDIT"));
        assert!(output.contains("Scan completed"));

        // Dependency type tag must appear in detailed mode
        assert!(output.contains("[direct]"));

        // CVSS score must appear in detailed mode (test data has cvss_score: Some(7.5))
        assert!(output.contains("CVSS: 7.5"));

        // References must appear in detailed mode (test data has one reference)
        assert!(output.contains("References:"));
        assert!(output.contains("https://example.com/advisory"));
    }

    #[test]
    fn test_detailed_report_cvss_version_tag() {
        let report = create_test_report_with_extras();
        let output = generate_human_report(
            &report,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        // Transitive dep has cvss_version: Some(3) → version tag must appear
        assert!(output.contains("CVSS: 5.5 (v3)"));
        // Direct dep has cvss_version: None → plain score, no version tag
        assert!(output.contains("CVSS: 7.5"));
        assert!(!output.contains("CVSS: 7.5 (v"));
    }

    #[test]
    fn test_detailed_report_transitive_tag() {
        let report = create_test_report_with_extras();
        let output = generate_human_report(
            &report,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(output.contains("[direct]"));
        assert!(output.contains("[transitive]"));
    }

    #[test]
    fn test_transitive_finding_shows_via_root() {
        // transitive-package is pulled in by parent-lib; the rendered line must name it.
        let mut roots = std::collections::HashMap::new();
        roots.insert(
            crate::types::PackageName::new("transitive-package"),
            vec![crate::types::PackageName::new("parent-lib")],
        );
        let report = create_test_report_with_extras().with_transitive_roots(roots);
        let output = generate_human_report(
            &report,
            DetailLevel::Detailed,
            DisplayMode::Text,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(
            output.contains("(via parent-lib)"),
            "transitive finding must name its top-level dep; got:\n{output}"
        );
        // The direct finding must NOT get a "via" suffix.
        assert!(!output.contains("[direct] (via"));
    }

    #[test]
    fn test_compact_report_transitive_tag() {
        let report = create_test_report_with_extras();
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        // In compact tabled mode, values appear without brackets
        assert!(output.contains("direct"));
        assert!(output.contains("transitive"));
    }

    #[test]
    fn test_compact_table_has_headers() {
        let report = create_test_report();
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(output.contains("ID"));
        assert!(output.contains("Package"));
        assert!(output.contains("Version"));
        assert!(output.contains("Severity"));
        assert!(output.contains("Type"));
    }

    #[test]
    fn test_compact_fix_suggestions_table() {
        let mut report = create_test_report();
        report.fix_analysis.fix_suggestions = vec![FixSuggestion {
            package_name: PackageName::from_str("requests").unwrap(),
            current_version: Version::from_str("2.28.0").unwrap(),
            suggested_version: Version::from_str("2.31.0").unwrap(),
            vulnerability_id: "GHSA-j8r2-6x86-q33q".to_string(),
        }];

        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(output.contains("FIX SUGGESTIONS"));
        assert!(output.contains("Package"));
        assert!(output.contains("Suggested Fix"));
        assert!(output.contains("requests"));
        assert!(output.contains("2.28.0"));
        assert!(output.contains("2.31.0"));
        assert!(output.contains("│"));
    }

    #[test]
    fn test_fix_suggestions_multi_cve_shows_max_version() {
        let mut report = create_test_report();
        report.fix_analysis.fix_suggestions = vec![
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
        ];

        let output1 = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();
        let output2 = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        // Output must be identical across multiple calls (deterministic)
        assert_eq!(output1, output2);
        // Multi-CVE: the maximum fix version must be shown (covers all vulnerabilities)
        assert!(output1.contains("3.0.0"), "Maximum fix version must appear");
        // The lower version is not shown separately when a higher fix covers it
        assert!(
            !output1.contains("2.4.0"),
            "Minimum version must not appear when a higher fix exists"
        );
        assert!(
            output1.contains("fixes 2 vulnerabilities"),
            "Count of addressed vulnerabilities must appear"
        );
    }

    #[test]
    fn test_compact_maintenance_table() {
        let dependency_stats = DependencyStats {
            total_packages: 5,
            direct_packages: 3,
            transitive_packages: 2,
            by_source: HashMap::new(),
        };

        let database_stats = DatabaseStats {
            total_vulnerabilities: 0,
            total_packages: 0,
            severity_counts: HashMap::new(),
            packages_with_most_vulns: vec![],
        };

        let fix_analysis = FixAnalysis {
            total_matches: 0,
            fixable: 0,
            unfixable: 0,
            fix_suggestions: vec![],
        };

        let maintenance_issue = MaintenanceIssue::new(
            PackageName::from_str("old-pkg").unwrap(),
            Version::from_str("1.0.0").unwrap(),
            MaintenanceIssueType::Archived,
            None,
            true,
            None,
        );

        let report = crate::output::model::AuditReport::new(
            dependency_stats,
            database_stats,
            vec![],
            fix_analysis,
            vec![],
            vec![maintenance_issue],
        );

        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(output.contains("MAINTENANCE"));
        assert!(output.contains("Status"));
        assert!(output.contains("Package"));
        assert!(output.contains("Version"));
        assert!(output.contains("Type"));
        assert!(output.contains("ARCHIVED"));
        assert!(output.contains("old-pkg"));
        assert!(output.contains("direct"));
        assert!(output.contains("│"));
    }

    #[test]
    fn test_compact_report_withdrawn_tag() {
        use crate::vulnerability::database::{Severity, Vulnerability, VulnerabilityMatch};
        use chrono::Utc;

        let dependency_stats = DependencyStats {
            total_packages: 3,
            direct_packages: 3,
            transitive_packages: 0,
            by_source: HashMap::new(),
        };

        let database_stats = DatabaseStats {
            total_vulnerabilities: 0,
            total_packages: 0,
            severity_counts: HashMap::new(),
            packages_with_most_vulns: vec![],
        };

        let withdrawn_vuln = Vulnerability {
            id: "GHSA-withdrawn-0001".to_string(),
            summary: "Withdrawn advisory".to_string(),
            description: None,
            severity: Severity::Low,
            affected_versions: vec![],
            fixed_versions: vec![],
            references: vec![],
            cvss_score: None,
            cvss_version: None,
            published: None,
            modified: None,
            source: None,
            withdrawn: Some(Utc::now()),
            aliases: vec![],
        };

        let matches = vec![VulnerabilityMatch {
            package_name: PackageName::from_str("some-pkg").unwrap(),
            installed_version: Version::from_str("0.1.0").unwrap(),
            vulnerability: withdrawn_vuln,
            is_direct: true,
            source_file: None,
            groups: std::collections::BTreeSet::new(),
            suppressed: None,
        }];

        let fix_analysis = FixAnalysis {
            total_matches: 1,
            fixable: 0,
            unfixable: 1,
            fix_suggestions: vec![],
        };

        let report = crate::output::model::AuditReport::new(
            dependency_stats,
            database_stats,
            matches,
            fix_analysis,
            vec![],
            vec![],
        );

        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(output.contains("GHSA-withdrawn-0001"));
        assert!(output.contains("WITHDRAWN"));
    }

    #[test]
    fn test_compact_report_marks_script_source() {
        let mut report = create_test_report();
        report
            .matches
            .first_mut()
            .expect("test report has one match")
            .source_file = Some("tools/audit.py".to_string());

        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Text,
            &OutputStyles::default(),
        )
        .unwrap();

        assert!(output.contains("direct @ tools/audit.py"));
    }

    #[test]
    fn test_compact_text_display_no_table_borders() {
        let report = create_test_report();
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Text,
            &OutputStyles::default(),
        )
        .unwrap();

        // Text mode uses bracket syntax for severity and dep type
        assert!(output.contains("GHSA-test-1234"));
        assert!(output.contains("[HIGH]"));
        assert!(output.contains("direct"));
        // No table borders
        assert!(!output.contains('│'));
        assert!(!output.contains('╭'));
        assert!(!output.contains("──"));
    }

    #[test]
    fn test_compact_table_display_has_borders() {
        let report = create_test_report();
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        // Table mode uses tabled borders
        assert!(output.contains("GHSA-test-1234"));
        assert!(output.contains('│'));
        assert!(output.contains('╭'));
    }

    #[test]
    fn test_table_display_ignored_in_detailed_mode() {
        let report = create_test_report();
        let table_output = generate_human_report(
            &report,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();
        let text_output = generate_human_report(
            &report,
            DetailLevel::Detailed,
            DisplayMode::Text,
            &OutputStyles::default(),
        )
        .unwrap();

        assert_eq!(table_output, text_output);
    }

    #[test]
    fn test_minimal_safe_upgrade_picks_smallest_forward_branch() {
        let installed = Version::from_str("2.3.1").unwrap();
        // Multi-branch, unsorted: fixes on the 2.3.x, 2.4.x, and 3.0.x lines.
        let fixes = vec![
            Version::from_str("3.0.0").unwrap(),
            Version::from_str("2.4.0").unwrap(),
            Version::from_str("2.3.2").unwrap(),
        ];
        assert_eq!(
            crate::output::model::minimal_safe_upgrade(&fixes, &installed),
            Some(&Version::from_str("2.3.2").unwrap())
        );

        // Backport-only: every fix is at or below the installed version → no forward upgrade.
        let backports = vec![
            Version::from_str("2.3.1").unwrap(),
            Version::from_str("2.2.0").unwrap(),
        ];
        assert_eq!(
            crate::output::model::minimal_safe_upgrade(&backports, &installed),
            None
        );
    }

    #[test]
    fn test_detailed_fix_line_recommends_minimal_safe_upgrade() {
        use crate::vulnerability::database::{Severity, Vulnerability, VulnerabilityMatch};
        let vuln = Vulnerability {
            id: "CVE-2023-multi".to_string(),
            summary: "Multi-branch fix".to_string(),
            description: None,
            severity: Severity::High,
            affected_versions: vec![],
            fixed_versions: vec![
                Version::from_str("3.0.0").unwrap(),
                Version::from_str("2.4.0").unwrap(),
            ],
            references: vec![],
            cvss_score: None,
            cvss_version: None,
            published: None,
            modified: None,
            source: None,
            withdrawn: None,
            aliases: vec![],
        };
        let matches = vec![VulnerabilityMatch {
            package_name: PackageName::from_str("flask").unwrap(),
            installed_version: Version::from_str("2.3.1").unwrap(),
            vulnerability: vuln,
            is_direct: true,
            source_file: None,
            groups: std::collections::BTreeSet::new(),
            suppressed: None,
        }];
        let report = crate::output::model::AuditReport::new(
            DependencyStats {
                total_packages: 1,
                direct_packages: 1,
                transitive_packages: 0,
                by_source: HashMap::new(),
            },
            DatabaseStats {
                total_vulnerabilities: 0,
                total_packages: 0,
                severity_counts: HashMap::new(),
                packages_with_most_vulns: vec![],
            },
            matches,
            FixAnalysis {
                total_matches: 1,
                fixable: 1,
                unfixable: 0,
                fix_suggestions: vec![],
            },
            vec![],
            vec![],
        );

        let output = generate_human_report(
            &report,
            DetailLevel::Detailed,
            DisplayMode::Text,
            &OutputStyles::default(),
        )
        .unwrap();

        // Smallest branch above installed (2.4.0), not the arbitrary-first 3.0.0, and no "+".
        assert!(output.contains("Upgrade to 2.4.0"), "output: {output}");
        assert!(!output.contains("Upgrade to 3.0.0"));
    }

    #[test]
    fn test_why_it_failed_line() {
        for (at_threshold, unknown, malware, expected) in [
            (3, 0, 0, "FAILING: 3 findings at or above 'medium' — exit"),
            (0, 1, 0, "FAILING: 1 finding with unknown severity — exit"),
            (0, 0, 2, "FAILING: 2 malware findings — exit"),
            (
                1,
                2,
                1,
                "FAILING: 1 finding at or above 'medium', 2 with unknown severity, 1 malware — exit",
            ),
        ] {
            let report =
                create_test_report().with_fail_summary(Some(crate::output::model::FailSummary {
                    at_threshold,
                    unknown,
                    malware,
                    threshold: "medium".to_string(),
                }));
            let output = generate_human_report(
                &report,
                DetailLevel::Compact,
                DisplayMode::Table,
                &OutputStyles::default(),
            )
            .unwrap();

            assert!(output.contains(expected), "output: {output}");
        }
    }

    #[test]
    fn test_suppressed_summary_line_pluralizes() {
        use crate::vulnerability::database::SuppressionReason;
        let mut report = create_test_report();
        report.matches.first_mut().unwrap().suppressed = Some(SuppressionReason::IgnoredPackage);
        let output = generate_human_report(
            &report,
            DetailLevel::Compact,
            DisplayMode::Table,
            &OutputStyles::default(),
        )
        .unwrap();

        // One suppressed finding → singular "1 finding suppressed by policy".
        assert!(
            output.contains("SUPPRESSED: 1 finding suppressed by policy"),
            "output: {output}"
        );
    }
}
