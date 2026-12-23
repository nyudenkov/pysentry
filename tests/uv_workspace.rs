// SPDX-License-Identifier: MIT
//
// Regression guard: in a uv workspace the main dependencies are declared by the member
// packages, but only the root `pyproject.toml` was read for them. `--exclude-extra` dropped a
// production package that a group also needs, `--direct-only` scanned nothing, and a lenient
// `[groups.*]` threshold loosened the global `fail_on` for production packages. Each of these
// exited 0 with known vulnerabilities in the lock.
//
// The expected package sets come from uv itself (`tests/fixtures/uv_expected.py`), one
// `expected.json` per fixture. uv leaves out the packages that live in the project; PySentry
// scans the ones that have a version, so they are subtracted here by name.
//
// skipped: two versions of one package in a workspace; add when version forks get their own
// reference fixture.

// Test helpers, not `#[test]` fns, so clippy's allow-expect-in-tests does not cover them.
#![allow(clippy::expect_used)]

use pysentry::parsers::graph::{build_group_attribution, build_main_reachable};
use pysentry::{AuditCache, DependencyScanner};
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};
use tempfile::TempDir;

/// The group is declared by a member; the root has no `[project]`.
const MEMBER_GROUP: Fixture = Fixture("uv-workspace/member-group", &["api", "worker"]);
/// The group is declared by a root that has no `[project]`.
const ROOT_GROUP: Fixture = Fixture("uv-workspace/root-group", &["api"]);
/// The root is a project that depends on a member with an extra, and both declare a group.
const ROOT_PROJECT: Fixture = Fixture("uv-workspace/root-project", &["api", "app"]);
/// One project, no workspace.
const SINGLE_PROJECT: Fixture = Fixture("per-group-scope", &["per-group-fixture"]);

const ALL: [Fixture; 4] = [MEMBER_GROUP, ROOT_GROUP, ROOT_PROJECT, SINGLE_PROJECT];

/// Directory under `tests/fixtures` and the names of the packages that live in the project.
#[derive(Clone, Copy, Debug)]
struct Fixture(&'static str, &'static [&'static str]);

/// `name==version` of third-party packages.
type Packages = BTreeSet<String>;

#[derive(serde::Deserialize)]
struct Expected {
    all: Packages,
    production: Packages,
    direct: Packages,
    groups: BTreeMap<String, Packages>,
}

impl Fixture {
    fn path(self) -> PathBuf {
        Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures")
            .join(self.0)
    }

    fn expected(self) -> Expected {
        let json = std::fs::read(self.path().join("expected.json")).expect("read expected.json");
        serde_json::from_slice(&json).expect("parse expected.json")
    }

    async fn scan(
        self,
        include_optional: bool,
        direct_only: bool,
        group: Option<&str>,
    ) -> Packages {
        let groups = group.map(|name| HashSet::from([name.to_string()]));
        let (packages, _, _) =
            DependencyScanner::new(true, include_optional, direct_only, None, groups)
                .scan_project(&self.path())
                .await
                .expect("scan fixture");
        packages
            .iter()
            .filter(|package| !self.1.contains(&package.name.as_str()))
            .map(|package| format!("{}=={}", package.name, package.version))
            .collect()
    }
}

fn names(packages: &Packages) -> BTreeSet<String> {
    packages
        .iter()
        .filter_map(|package| package.split_once("=="))
        .map(|(name, _)| name.to_string())
        .collect()
}

#[tokio::test]
async fn test_scan_without_flags_finds_every_locked_package() {
    for fixture in ALL {
        let expected = fixture.expected();
        assert_eq!(
            fixture.scan(true, false, None).await,
            expected.all,
            "{fixture:?}"
        );
    }
}

#[tokio::test]
async fn test_exclude_extra_keeps_exactly_the_production_packages() {
    for fixture in ALL {
        let expected = fixture.expected();
        assert_eq!(
            fixture.scan(false, false, None).await,
            expected.production,
            "{fixture:?}"
        );
    }
}

#[tokio::test]
async fn test_direct_only_finds_what_every_member_declares() {
    for fixture in ALL {
        let expected = fixture.expected();
        assert_eq!(
            fixture.scan(true, true, None).await,
            expected.direct,
            "{fixture:?}"
        );
        assert_eq!(
            fixture.scan(false, true, None).await,
            &expected.direct & &expected.production,
            "with --exclude-extra: {fixture:?}"
        );
    }
}

#[tokio::test]
async fn test_group_finds_production_and_the_group() {
    for fixture in ALL {
        let expected = fixture.expected();
        for (group, packages) in &expected.groups {
            assert_eq!(
                fixture.scan(true, false, Some(group)).await,
                &expected.production | packages,
                "--group {group}: {fixture:?}"
            );
        }
    }
}

// The two sets behind `[groups.*]` thresholds: production packages keep the global `fail_on`,
// and a package only a group needs takes the threshold of that group.
#[tokio::test]
async fn test_group_threshold_attribution_matches_uv() {
    for fixture in ALL {
        let expected = fixture.expected();
        let third_party = |name: &str| !fixture.1.contains(&name);

        let main_reachable: BTreeSet<String> = build_main_reachable(&fixture.path(), "uv.lock")
            .await
            .iter()
            .map(ToString::to_string)
            .filter(|name| third_party(name))
            .collect();
        assert_eq!(main_reachable, names(&expected.production), "{fixture:?}");

        let attribution = build_group_attribution(&fixture.path(), "uv.lock").await;
        for (group, packages) in &expected.groups {
            let attributed: BTreeSet<String> = attribution
                .iter()
                .filter(|(_, groups)| groups.contains(group))
                .map(|(name, _)| name.to_string())
                .filter(|name| third_party(name))
                .collect();
            assert_eq!(attributed, names(packages), "group {group}: {fixture:?}");
        }
    }
}

/// Exit code of the binary when `vulnerable` (`name==version`) is the only package with an
/// advisory (severity high), the global threshold is medium and every group has `critical`.
///
/// Hermetic, the same way as `group_thresholds_pylock.rs`: PyPI is the only source, its
/// `pypi-v3` cache is seeded, and the proxy variables point at a closed port.
async fn exit_code(fixture: Fixture, vulnerable: &str, args: &[&str]) -> Option<i32> {
    let expected = fixture.expected();
    let work_dir = TempDir::new().expect("tempdir");
    let config = work_dir.path().join("config.toml");
    let mut policy = "version = 1\n\n[defaults]\nfail_on = \"medium\"\n".to_string();
    for group in expected.groups.keys() {
        policy.push_str(&format!("\n[groups.{group}]\nfail_on = \"critical\"\n"));
    }
    std::fs::write(&config, policy).expect("write config");

    assert!(expected.all.contains(vulnerable), "{vulnerable} is locked");
    let cache = AuditCache::new(work_dir.path().join("cache"));
    let local = fixture.1.iter().map(|name| format!("{name}==0.1.0"));
    for package in expected.all.iter().cloned().chain(local) {
        let (name, version) = package.split_once("==").expect("name==version");
        let advisories = if package == vulnerable {
            format!(
                r#"[{{"id":"TEST-0001","summary":"seeded advisory","description":null,"severity":"high","affected_versions":[{{"min":"{version}","max":"{version}","constraint":"=={version}","max_inclusive":true}}],"fixed_versions":[],"references":[],"cvss_score":null,"cvss_version":null,"published":null,"modified":null,"source":"pypi","withdrawn":null,"aliases":[]}}]"#
            )
        } else {
            "[]".to_string()
        };
        cache
            .database_entry(&format!("pypi-v3-{name}-{version}"))
            .write(advisories.as_bytes())
            .await
            .expect("seed PyPI cache");
    }

    let output = std::process::Command::new(env!("CARGO_BIN_EXE_pysentry"))
        .arg(fixture.path())
        .args(["--sources", "pypi", "--format", "json"])
        .args(["--no-maintenance-check", "--no-ci-detect"])
        .args(args)
        .arg("--cache-dir")
        .arg(work_dir.path().join("cache"))
        .env("PYSENTRY_CONFIG", &config)
        .env_remove("PYSENTRY_NO_CONFIG")
        .env("HTTPS_PROXY", "http://127.0.0.1:9")
        .env("HTTP_PROXY", "http://127.0.0.1:9")
        .env("ALL_PROXY", "http://127.0.0.1:9")
        .env_remove("NO_PROXY")
        .env_remove("no_proxy")
        .output()
        .expect("run pysentry");
    let stdout = String::from_utf8_lossy(&output.stdout);
    assert!(
        stdout.contains("TEST-0001"),
        "the seeded finding is reported\n{stdout}\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.status.code()
}

#[tokio::test]
async fn test_lenient_group_threshold_loosens_group_only_packages_and_nothing_else() {
    for fixture in [MEMBER_GROUP, ROOT_GROUP, ROOT_PROJECT] {
        assert_eq!(
            exit_code(fixture, "requests==2.25.0", &[]).await,
            Some(1),
            "requests ships to production, so the global threshold holds: {fixture:?}"
        );
        assert_eq!(
            exit_code(fixture, "responses==0.12.1", &[]).await,
            Some(0),
            "only the dev group needs responses: {fixture:?}"
        );
    }
    // A group of a member that the root project depends on.
    assert_eq!(
        exit_code(ROOT_PROJECT, "iniconfig==2.0.0", &[]).await,
        Some(0)
    );
}

#[tokio::test]
async fn test_production_finding_fails_the_run_under_every_scope_flag() {
    for fixture in [MEMBER_GROUP, ROOT_GROUP, ROOT_PROJECT] {
        for args in [["--exclude-extra"].as_slice(), &["--direct-only"]] {
            assert_eq!(
                exit_code(fixture, "requests==2.25.0", args).await,
                Some(1),
                "{args:?}: {fixture:?}"
            );
        }
    }
}
