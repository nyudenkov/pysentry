// SPDX-License-Identifier: MIT

use async_trait::async_trait;
use std::fmt;
use std::str::FromStr;

use crate::types::Version;
use crate::{Result, VersionRange, VulnerabilityDatabase};

pub(crate) use self::osv::OsvSource;
pub(crate) use self::pypa::PypaSource;
pub(crate) use self::pypi::PypiSource;

pub(crate) mod osv;
mod pypa;
mod pypi;
pub(crate) mod retry;

fn truncate_chars(value: &str, max_chars: usize) -> &str {
    for (count, (idx, _)) in value.char_indices().enumerate() {
        if count == max_chars {
            return &value[..idx];
        }
    }
    value
}

fn parse_cvss_score(score_str: &str) -> Option<f32> {
    use polycvss::{Score, Vector};

    if score_str.starts_with("CVSS:") {
        if let Ok(vector) = score_str.parse::<Vector>() {
            return Some(f32::from(Score::from(vector)));
        }
    }

    score_str.parse::<f32>().ok()
}

fn detect_cvss_version(severity_type: &str, score_str: &str) -> u8 {
    if severity_type.contains("V4")
        || severity_type.contains("v4")
        || score_str.starts_with("CVSS:4")
    {
        4
    } else if severity_type.contains("V3")
        || severity_type.contains("v3")
        || score_str.starts_with("CVSS:3")
    {
        3
    } else if severity_type.contains("V2")
        || severity_type.contains("v2")
        || score_str.starts_with("CVSS:2")
    {
        2
    } else {
        0
    }
}

fn extract_best_cvss_score<'a>(
    entries: impl Iterator<Item = (&'a str, &'a str)>,
) -> Option<(f32, u8)> {
    let mut tagged: Vec<(u8, &str, &str)> = entries
        .map(|(stype, score)| (detect_cvss_version(stype, score), stype, score))
        .collect();

    if tagged.is_empty() {
        return None;
    }

    tagged.sort_by_key(|b| std::cmp::Reverse(b.0));

    // invariant: emptiness checked above, so index 0 always exists.
    #[allow(clippy::indexing_slicing)]
    let mut current_version = tagged[0].0;
    let mut best_score: Option<f32> = None;
    let mut best_version: u8 = 0;

    for &(version, _stype, score_str) in &tagged {
        if version < current_version {
            if best_score.is_some() {
                break;
            }
            current_version = version;
        }
        if let Some(score) = parse_cvss_score(score_str) {
            match best_score {
                None => {
                    best_score = Some(score);
                    best_version = version;
                }
                Some(current) if score.total_cmp(&current) == std::cmp::Ordering::Greater => {
                    best_score = Some(score);
                    best_version = version;
                }
                _ => {}
            }
        }
    }

    best_score.map(|score| (score, best_version))
}

/// Parse the upper bound (`fixed` or `last_affected`) of an ECOSYSTEM/SEMVER range.
///
/// Advisory feeds carry bounds that are not PEP 440, such as `2.10.0-NA` or
/// `2.6.0-cu124`. Dropping such a bound leaves the range open-ended, so every
/// version of the package gets flagged (issue #180). Fall back to the leading
/// numeric release instead. `None` means not even that could be read, and the
/// caller keeps the range open.
///
/// For range bounds only. Never feed it GIT ranges or use it for fix suggestions:
/// the leading digits of a commit hash pass as a version.
// ponytail: the fallback can put the ceiling too low when the dropped suffix marked
// something newer than the bare release (`9.3.1-2.1` becomes `9.3.1`, so `9.3.1.post2`
// is missed). Closing that needs release-segment matching in `VersionRange`, which
// changes the cached payload. Do it when such a miss is reported.
fn parse_upper_bound(raw: &str) -> Option<Version> {
    if let Ok(version) = Version::from_str(raw) {
        return Some(version);
    }

    let release_end = raw
        .find(|character: char| !character.is_ascii_digit() && character != '.')
        .unwrap_or(raw.len());
    let release = raw.get(..release_end).unwrap_or_default();

    match Version::from_str(release.trim_end_matches('.')) {
        Ok(version) => {
            tracing::debug!("Advisory bound '{raw}' is not PEP 440, using '{version}'");
            Some(version)
        }
        Err(_) => {
            tracing::warn!("Advisory bound '{raw}' is not a version, range left unbounded");
            None
        }
    }
}

/// One `introduced` and the bounds that close it, while an ECOSYSTEM/SEMVER range is read.
#[derive(Default)]
struct RangeBounds {
    min: Option<Version>,
    max: Option<Version>,
    has_fixed: bool,
}

impl RangeBounds {
    fn into_range(self) -> VersionRange {
        let max_inclusive = !self.has_fixed && self.max.is_some();
        let constraint = match (&self.min, &self.max, max_inclusive) {
            (Some(min), Some(max), true) => format!(">={min},<={max}"),
            (Some(min), Some(max), false) => format!(">={min},<{max}"),
            (Some(min), None, _) => format!(">={min}"),
            (None, Some(max), true) => format!("<={max}"),
            (None, Some(max), false) => format!("<{max}"),
            (None, None, _) => "*".to_string(),
        };
        VersionRange {
            min: self.min,
            max: self.max,
            constraint,
            max_inclusive,
        }
    }
}

/// The version ranges that one ECOSYSTEM/SEMVER range's events describe: one per
/// `introduced`, closed by the `fixed` or `last_affected` events that follow it.
///
/// A single min/max pair for the whole range kept only the last pair: `<2.2.24` and
/// `>=3.0,<3.1.12` vanished behind `>=3.2,<3.2.4`, and a trailing open `introduced` after a
/// `fixed` gave a range no version satisfies. Events are read in the order listed, because
/// some records list their pairs out of version order (`2.5`..`2.5.5`, then `2.4`..`2.4.5.0`).
/// Within one pair the rules are as before: a later `fixed` replaces an earlier one, and
/// several `last_affected` events take the highest unless a `fixed` came first. An
/// `introduced` while the pair is still open moves its start down, never up.
///
/// `parse_introduced` gives the lower bound, since providers differ on `introduced: "0"`.
/// Events are `(introduced, fixed, last_affected)`.
fn ranges_from_events<'a>(
    events: impl IntoIterator<Item = (Option<&'a str>, Option<&'a str>, Option<&'a str>)>,
    parse_introduced: impl Fn(&str) -> Option<Version>,
) -> Vec<VersionRange> {
    let mut ranges = Vec::new();
    let mut current: Option<RangeBounds> = None;

    for (introduced, fixed, last_affected) in events {
        if let Some(raw) = introduced {
            let start = parse_introduced(raw);
            match current.as_mut() {
                // Still open: the interval starts at the lower of the two starts, and no
                // lower bound (`None`) is the lowest.
                Some(bounds) if bounds.max.is_none() => {
                    bounds.min = bounds
                        .min
                        .take()
                        .zip(start)
                        .map(|(open, new)| open.min(new));
                }
                _ => {
                    ranges.extend(current.take().map(RangeBounds::into_range));
                    current = Some(RangeBounds {
                        min: start,
                        ..RangeBounds::default()
                    });
                }
            }
        }
        if let Some(version) = fixed.and_then(parse_upper_bound) {
            let bounds = current.get_or_insert_with(RangeBounds::default);
            bounds.max = Some(version);
            bounds.has_fixed = true;
        }
        if let Some(version) = last_affected.and_then(parse_upper_bound) {
            let bounds = current.get_or_insert_with(RangeBounds::default);
            if !bounds.has_fixed {
                bounds.max = bounds.max.take().max(Some(version));
            }
        }
    }

    ranges.extend(current.map(RangeBounds::into_range));
    // A range with no usable events stays unbounded, as before.
    if ranges.is_empty() {
        ranges.push(RangeBounds::default().into_range());
    }
    ranges
}

/// Trait for vulnerability data sources
#[async_trait]
pub trait VulnerabilityProvider: Send + Sync {
    /// Name of the vulnerability source
    fn name(&self) -> &'static str;

    /// Fetch vulnerabilities for the given packages
    async fn fetch_vulnerabilities(
        &self,
        packages: &[(String, String)], // (name, version) pairs
    ) -> Result<VulnerabilityDatabase>;
}

/// Enum representing available vulnerability sources
pub enum VulnerabilitySource {
    /// `PyPA` Advisory Database (ZIP download)
    PypaZip(PypaSource),
    /// PyPI JSON API
    Pypi(PypiSource),
    /// OSV.dev batch API
    Osv(OsvSource),
}

impl VulnerabilitySource {
    /// Create a new vulnerability source from the CLI option
    pub fn new(
        source: crate::types::VulnerabilitySource,
        cache: crate::AuditCache,
        no_cache: bool,
        http_config: crate::config::HttpConfig,
        vulnerability_ttl: u64,
    ) -> Self {
        match source {
            crate::types::VulnerabilitySource::Pypa => VulnerabilitySource::PypaZip(
                PypaSource::new(cache, no_cache, http_config, vulnerability_ttl),
            ),
            crate::types::VulnerabilitySource::Pypi => VulnerabilitySource::Pypi(PypiSource::new(
                cache,
                no_cache,
                http_config,
                vulnerability_ttl,
            )),
            crate::types::VulnerabilitySource::Osv => VulnerabilitySource::Osv(OsvSource::new(
                cache,
                no_cache,
                http_config,
                vulnerability_ttl,
            )),
        }
    }

    /// Get the name of the source
    pub fn name(&self) -> &'static str {
        match self {
            VulnerabilitySource::PypaZip(s) => s.name(),
            VulnerabilitySource::Pypi(s) => s.name(),
            VulnerabilitySource::Osv(s) => s.name(),
        }
    }

    /// Fetch vulnerabilities for the given packages
    pub async fn fetch_vulnerabilities(
        &self,
        packages: &[(String, String)],
    ) -> Result<VulnerabilityDatabase> {
        match self {
            VulnerabilitySource::PypaZip(s) => s.fetch_vulnerabilities(packages).await,
            VulnerabilitySource::Pypi(s) => s.fetch_vulnerabilities(packages).await,
            VulnerabilitySource::Osv(s) => s.fetch_vulnerabilities(packages).await,
        }
    }
}

impl fmt::Debug for VulnerabilitySource {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "VulnerabilitySource({})", self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vulnerability::Severity;

    #[test]
    fn test_cvss_version_detection() {
        assert_eq!(detect_cvss_version("CVSS_V4", ""), 4);
        assert_eq!(detect_cvss_version("CVSS_V3", ""), 3);
        assert_eq!(detect_cvss_version("CVSS_V2", ""), 2);
        assert_eq!(
            detect_cvss_version(
                "UNKNOWN",
                "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
            ),
            4
        );
        assert_eq!(
            detect_cvss_version("UNKNOWN", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"),
            3
        );
        assert_eq!(detect_cvss_version("UNKNOWN", "7.5"), 0);
    }

    #[test]
    fn test_cvss_prefers_v3_over_v2() {
        let entries = vec![("CVSS_V2", "4.0"), ("CVSS_V3", "7.5")];
        let result = extract_best_cvss_score(entries.into_iter());
        assert_eq!(result, Some((7.5, 3)));
    }

    #[test]
    fn test_cvss_prefers_v4_over_v3() {
        let entries = vec![("CVSS_V3", "9.0"), ("CVSS_V4", "8.5")];
        let result = extract_best_cvss_score(entries.into_iter());
        assert_eq!(result, Some((8.5, 4)));
    }

    #[test]
    fn test_cvss_max_within_same_version() {
        let entries = vec![("CVSS_V3", "5.0"), ("CVSS_V3", "8.5"), ("CVSS_V3", "7.0")];
        let result = extract_best_cvss_score(entries.into_iter());
        assert_eq!(result, Some((8.5, 3)));
    }

    #[test]
    fn test_cvss_empty_entries() {
        let entries: Vec<(&str, &str)> = vec![];
        assert_eq!(extract_best_cvss_score(entries.into_iter()), None);
    }

    #[test]
    fn test_cvss_unparseable_entries() {
        let entries = vec![("UNKNOWN", "not-a-score"), ("UNKNOWN", "CRITICAL")];
        assert_eq!(extract_best_cvss_score(entries.into_iter()), None);
    }

    #[test]
    fn test_cvss_vector_with_version_detection() {
        let entries = vec![("CVSS_V3", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")];
        let result = extract_best_cvss_score(entries.into_iter());
        assert!(result.is_some());
        let (score, version) = result.unwrap();
        assert!(score >= 9.0);
        assert_eq!(version, 3);
    }

    #[test]
    fn test_parse_upper_bound() {
        let parsed = |raw: &str| parse_upper_bound(raw).map(|version| version.to_string());

        // Valid PEP 440 stays exact, pre-releases included.
        assert_eq!(parsed("2.10.0").as_deref(), Some("2.10.0"));
        assert_eq!(parsed("2.9.0-beta1").as_deref(), Some("2.9.0b1"));
        // Values found in the PyPA advisory database (issue #180).
        assert_eq!(parsed("2.10.0-NA").as_deref(), Some("2.10.0"));
        assert_eq!(parsed("2.6.0-cu124").as_deref(), Some("2.6.0"));
        assert_eq!(parsed("0.2.0-alpha\\\\.33").as_deref(), Some("0.2.0"));
        assert_eq!(parsed("2024-09-25").as_deref(), Some("2024"));
        // Nothing numeric to anchor on: the caller keeps the range open.
        assert_eq!(parsed("not-a-version"), None);
        assert_eq!(parsed(""), None);
    }

    #[test]
    fn test_severity_from_cvss_score_thresholds() {
        assert_eq!(Severity::from_cvss_score(10.0), Severity::Critical);
        assert_eq!(Severity::from_cvss_score(9.0), Severity::Critical);
        assert_eq!(Severity::from_cvss_score(8.9), Severity::High);
        assert_eq!(Severity::from_cvss_score(7.0), Severity::High);
        assert_eq!(Severity::from_cvss_score(6.9), Severity::Medium);
        assert_eq!(Severity::from_cvss_score(4.0), Severity::Medium);
        assert_eq!(Severity::from_cvss_score(3.9), Severity::Low);
        assert_eq!(Severity::from_cvss_score(0.0), Severity::Low);
    }
}
