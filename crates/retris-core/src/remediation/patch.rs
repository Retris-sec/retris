//! Typed `PackagePatch` remediation proposals (TASK-020, D-020-02/03).
//!
//! Pure validation only: no I/O, no process execution. Every RPM identifier
//! is checked against a strict allowlist before it can reach a store write,
//! an IPC frame, or the privileged helper.

use std::cmp::Ordering;

use crate::error::{Error, Result};
use crate::vuln::evr::{compare_evr, Evr};
use crate::vuln::report::VulnReportEntry;

/// Maximum packages per transaction proposal (D-020-03).
pub const MAX_PATCH_PACKAGES: usize = 10;
/// Maximum characters of one RPM name or EVR string.
pub const MAX_RPM_IDENT_CHARS: usize = 128;
/// Minimum free space required on `/var` and `/usr` (D-020-03).
pub const MIN_FREE_BYTES: u64 = 256 * 1024 * 1024;
/// Protected / high-blast-radius package-name prefixes (D-020-03).
pub const PROTECTED_PREFIXES: &[&str] = &[
    "kernel",
    "grub2",
    "shim",
    "systemd",
    "glibc",
    "rpm",
    "dnf5",
    "openssh-server",
];

/// One validated package upgrade target.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchTarget {
    pub name: String,
    pub fixed_evr: String,
}

/// Validated `PackagePatch` proposal (`1..=10` targets).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchProposal {
    pub targets: Vec<PatchTarget>,
    pub exposure_correlated: bool,
}

/// Returns true when `name` starts with a protected prefix.
pub fn is_protected(name: &str) -> bool {
    PROTECTED_PREFIXES.iter().any(|p| name.starts_with(p))
}

fn check_common(s: &str, extra: &[char], what: &'static str) -> Result<()> {
    if s.is_empty() || s.len() > MAX_RPM_IDENT_CHARS {
        return Err(Error::usage(format!("invalid {what}: bad length")));
    }
    if s.starts_with('-') {
        return Err(Error::usage(format!("invalid {what}: leading '-'")));
    }
    let ok = s.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-') || extra.contains(&c)
    });
    if !ok {
        return Err(Error::usage(format!(
            "invalid {what}: disallowed character"
        )));
    }
    Ok(())
}

/// Validates an RPM package name (`[A-Za-z0-9._+-]`, `1..=128`, no leading `-`).
pub fn validate_package_name(name: &str) -> Result<()> {
    check_common(name, &[], "package name")
}

/// Validates an RPM EVR string (`[A-Za-z0-9._+:-]`, `1..=128`, no leading `-`).
pub fn validate_evr(evr: &str) -> Result<()> {
    check_common(evr, &[':', '~', '^'], "evr")
}

/// Parses `[epoch:]version-release` into an [`Evr`].
pub fn parse_evr(s: &str) -> Result<Evr> {
    validate_evr(s)?;
    let (epoch, rest) = match s.split_once(':') {
        Some((e, r)) => (
            e.parse::<u32>()
                .map_err(|_| Error::usage("invalid evr epoch"))?,
            r,
        ),
        None => (0, s),
    };
    let (version, release) = rest
        .rsplit_once('-')
        .ok_or_else(|| Error::usage("invalid evr: missing release"))?;
    if version.is_empty() || release.is_empty() || version.contains(':') {
        return Err(Error::usage("invalid evr"));
    }
    Ok(Evr {
        epoch,
        version: version.to_string(),
        release: release.to_string(),
    })
}

/// True when `installed` is strictly older than `fixed` (precheck 1).
pub fn is_older_than_fixed(installed: &str, fixed: &str) -> Result<bool> {
    Ok(compare_evr(&parse_evr(installed)?, &parse_evr(fixed)?) == Ordering::Less)
}

/// True when `installed >= fixed` (post-patch verification).
pub fn satisfies_fixed(installed: &str, fixed: &str) -> Result<bool> {
    Ok(!is_older_than_fixed(installed, fixed)?)
}

impl PatchProposal {
    /// Validates targets: count, identifiers, denylist, duplicates.
    pub fn new(targets: Vec<PatchTarget>, exposure_correlated: bool) -> Result<Self> {
        if targets.is_empty() || targets.len() > MAX_PATCH_PACKAGES {
            return Err(Error::usage("invalid patch proposal: package count"));
        }
        for (i, t) in targets.iter().enumerate() {
            validate_package_name(&t.name)?;
            validate_evr(&t.fixed_evr)?;
            parse_evr(&t.fixed_evr)?;
            if is_protected(&t.name) {
                return Err(Error::usage("invalid patch proposal: protected package"));
            }
            if targets[..i].iter().any(|o| o.name == t.name) {
                return Err(Error::usage("invalid patch proposal: duplicate package"));
            }
        }
        Ok(Self {
            targets,
            exposure_correlated,
        })
    }

    /// Adapter from a verified M3 finding (TASK-017/019).
    pub fn from_finding(entry: &VulnReportEntry) -> Result<Self> {
        Self::new(
            vec![PatchTarget {
                name: entry.asset.name.clone(),
                fixed_evr: entry.evidence.fixed_evr.clone(),
            }],
            entry.risk_context.exposure_correlated,
        )
    }

    /// Package names, in order.
    pub fn names(&self) -> Vec<&str> {
        self.targets.iter().map(|t| t.name.as_str()).collect()
    }
}

#[cfg(test)]
mod remediation_patch {
    use super::*;

    fn t(n: &str, e: &str) -> PatchTarget {
        PatchTarget {
            name: n.into(),
            fixed_evr: e.into(),
        }
    }

    #[test]
    fn accepts_valid_target() {
        let p = PatchProposal::new(vec![t("openssl", "1:3.2.1-2.fc44")], true).unwrap();
        assert_eq!(p.names(), vec!["openssl"]);
        assert!(p.exposure_correlated);
    }

    #[test]
    fn rejects_bad_names() {
        for n in [
            "",
            "-rf",
            "a b",
            "a;b",
            "a$(x)",
            "a`b`",
            "a/b",
            "é",
            &"a".repeat(129),
        ] {
            assert!(validate_package_name(n).is_err(), "{n:?}");
        }
    }

    #[test]
    fn rejects_bad_evr() {
        for e in [
            "",
            "-1",
            "1.0 -1",
            "1.0-1;x",
            "1.0",
            "x:1-1",
            &"1".repeat(129),
        ] {
            assert!(
                PatchProposal::new(vec![t("curl", e)], false).is_err(),
                "{e:?}"
            );
        }
    }

    #[test]
    fn rejects_protected_packages() {
        for n in [
            "kernel",
            "kernel-core",
            "grub2-common",
            "shim-x64",
            "systemd-libs",
            "glibc",
            "rpm",
            "rpm-libs",
            "dnf5",
            "dnf5-plugins",
            "openssh-server",
        ] {
            assert!(
                PatchProposal::new(vec![t(n, "1.0-1")], false).is_err(),
                "{n}"
            );
        }
        assert!(PatchProposal::new(vec![t("openssh-clients", "9.0-1")], false).is_ok());
    }

    #[test]
    fn rejects_count_and_duplicates() {
        assert!(PatchProposal::new(vec![], false).is_err());
        let many: Vec<_> = (0..11).map(|i| t(&format!("pkg{i}"), "1.0-1")).collect();
        assert!(PatchProposal::new(many, false).is_err());
        let ten: Vec<_> = (0..10).map(|i| t(&format!("pkg{i}"), "1.0-1")).collect();
        assert!(PatchProposal::new(ten, false).is_ok());
        assert!(PatchProposal::new(vec![t("a", "1.0-1"), t("a", "1.0-1")], false).is_err());
    }

    #[test]
    fn evr_comparison() {
        assert!(is_older_than_fixed("1.0-1.fc44", "1.0-2.fc44").unwrap());
        assert!(!is_older_than_fixed("1.0-2.fc44", "1.0-2.fc44").unwrap());
        assert!(satisfies_fixed("1:0.9-1", "0:2.0-1").unwrap());
        assert!(!satisfies_fixed("0:1.0-1", "0:1.0-2").unwrap());
        assert!(parse_evr("1.0").is_err());
    }
}
