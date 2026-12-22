// SPDX-License-Identifier: MIT

//! Output generation module

pub use model::{AuditReport, AuditSummary, DetailLevel, DisplayMode};
pub use styles::OutputStyles;

pub(crate) mod human;
pub(crate) mod json;
pub(crate) mod markdown;
pub(crate) mod model;
pub(crate) mod sarif;
pub(crate) mod styles;

use crate::types::AuditFormat;
use human::generate_human_report;
use json::generate_json_report;
use markdown::generate_markdown_report;
use sarif::generate_sarif_report;
use std::path::Path;

pub fn generate_report(
    report: &AuditReport,
    format: AuditFormat,
    project_root: Option<&Path>,
    detail_level: DetailLevel,
    display_mode: DisplayMode,
    styles: &OutputStyles,
) -> Result<String, Box<dyn std::error::Error>> {
    match format {
        AuditFormat::Human => generate_human_report(report, detail_level, display_mode, styles),
        AuditFormat::Json => generate_json_report(report),
        AuditFormat::Markdown => generate_markdown_report(report),
        AuditFormat::Sarif => generate_sarif_report(report, project_root),
    }
}

#[cfg(test)]
mod tests {
    // Indexing into fixtures/parsed results is the norm in tests; a panic on a
    // bad index is an acceptable test failure.
    #![allow(clippy::indexing_slicing)]
    use super::*;
    use crate::output::model::test_helpers::create_test_report;
    use crate::types::AuditFormat;

    #[test]
    fn test_generate_report_all_formats() {
        let report = create_test_report();
        let project_root = Some(std::path::Path::new("."));
        let styles = OutputStyles::default();

        let human_output = generate_report(
            &report,
            AuditFormat::Human,
            project_root,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &styles,
        )
        .unwrap();
        assert!(human_output.contains("PYSENTRY SECURITY AUDIT"));
        assert!(human_output.contains("GHSA-test-1234"));

        let json_output = generate_report(
            &report,
            AuditFormat::Json,
            project_root,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &styles,
        )
        .unwrap();
        let json: serde_json::Value = serde_json::from_str(&json_output).unwrap();
        assert_eq!(json["total_packages"], 10);

        let sarif_output = generate_report(
            &report,
            AuditFormat::Sarif,
            project_root,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &styles,
        )
        .unwrap();
        let sarif: serde_json::Value = serde_json::from_str(&sarif_output).unwrap();
        assert_eq!(sarif["version"], "2.1.0");

        let markdown_output = generate_report(
            &report,
            AuditFormat::Markdown,
            project_root,
            DetailLevel::Detailed,
            DisplayMode::Table,
            &styles,
        )
        .unwrap();
        assert!(markdown_output.contains("# 🛡️ pysentry report"));
    }

    // The listed ID is not a MAL- one and the level is HIGH, so only the label and the link
    // tell the reader that this package is malware.
    #[test]
    fn test_malware_is_labelled_in_every_format() {
        let render = |report: &AuditReport, format, detail_level, display_mode| {
            generate_report(
                report,
                format,
                None,
                detail_level,
                display_mode,
                &OutputStyles::default(),
            )
            .unwrap()
        };
        let mut report = create_test_report();
        report.matches[0].vulnerability.aliases = vec!["MAL-2026-4174".to_string()];
        let link = "https://osv.dev/vulnerability/MAL-2026-4174";

        for (detail_level, display_mode) in [
            (DetailLevel::Compact, DisplayMode::Table),
            (DetailLevel::Compact, DisplayMode::Text),
            (DetailLevel::Detailed, DisplayMode::Table),
        ] {
            let human = render(&report, AuditFormat::Human, detail_level, display_mode);
            assert!(human.contains("SEVERITY:  1 MALWARE\n"), "{human}");
            assert!(
                human.contains(&format!("MALWARE: test-package 1.0.0 — {link}")),
                "{human}"
            );
            assert!(!human.contains("HIGH"), "{human}");
        }
        for markdown in [
            render(
                &report,
                AuditFormat::Markdown,
                DetailLevel::Compact,
                DisplayMode::Table,
            ),
            markdown::generate_markdown_summary(&report).unwrap(),
        ] {
            assert!(
                markdown.contains(&format!("**MALWARE:** `test-package` 1.0.0 — {link}")),
                "{markdown}"
            );
            assert!(!markdown.contains("HIGH"), "{markdown}");
        }

        let parse = |format| -> serde_json::Value {
            serde_json::from_str(&render(
                &report,
                format,
                DetailLevel::Compact,
                DisplayMode::Table,
            ))
            .unwrap()
        };
        let json = parse(AuditFormat::Json);
        assert_eq!(json["vulnerabilities"][0]["malware"], true);
        assert_eq!(json["vulnerabilities"][0]["severity"], "high");
        let sarif = parse(AuditFormat::Sarif);
        let run = &sarif["runs"][0];
        let rule = &run["tool"]["driver"]["rules"][0];
        assert_eq!(run["results"][0]["level"], "error");
        assert_eq!(rule["properties"]["security-severity"], "10.0");
        assert!(rule["properties"]["tags"]
            .as_array()
            .unwrap()
            .contains(&"malware".into()));

        // An ignored finding keeps the label but is not called out with a link.
        report.matches[0].suppressed =
            Some(crate::vulnerability::database::SuppressionReason::IgnoredPackage);
        let human = render(
            &report,
            AuditFormat::Human,
            DetailLevel::Compact,
            DisplayMode::Table,
        );
        assert!(
            human.contains("MALWARE") && !human.contains(link),
            "{human}"
        );
    }
}
