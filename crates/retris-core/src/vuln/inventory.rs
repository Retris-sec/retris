//! Unprivileged Fedora/RPM package inventory parser and gate (TASK-017).

use crate::error::{Error, Result};
use crate::vuln::evr::Evr;
use crate::vuln::{MAX_LINE_BYTES, MAX_PACKAGES};

/// Production path to the `rpm` binary.
pub const PROD_RPM_PATH: &str = "/usr/bin/rpm";

/// Fixed query format passed to `rpm -qa --qf`.
pub const RPM_QUERY_FORMAT: &str =
    "%{NAME}\\t%{EPOCHNUM}\\t%{VERSION}\\t%{RELEASE}\\t%{ARCH}\\t%{SOURCERPM}\\n";

/// One installed RPM package record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledPackage {
    pub name: String,
    pub epoch: u32,
    pub version: String,
    pub release: String,
    pub arch: String,
    pub sourcerpm: String,
    pub source_rpm_name: Option<String>,
}

impl InstalledPackage {
    /// Returns the EVR tuple for comparison.
    pub fn evr(&self) -> Evr {
        Evr {
            epoch: self.epoch,
            version: self.version.clone(),
            release: self.release.clone(),
        }
    }

    /// Formats as NEVRA (`name-epoch:version-release.arch`).
    pub fn nevra(&self) -> String {
        format!(
            "{}-{}:{}-{}.{}",
            self.name, self.epoch, self.version, self.release, self.arch
        )
    }
}

/// Trait abstracting local package inventory collection.
pub trait PackageInventory {
    /// Collects installed packages from the local host.
    fn collect(&self) -> Result<Vec<InstalledPackage>>;
}

/// Verifies `/etc/os-release` content identifies Fedora (`ID=fedora`).
pub fn check_os_release_fedora(content: &str) -> Result<()> {
    for raw_line in content.lines() {
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(Error::internal("os-release line exceeds byte cap"));
        }
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("ID=") {
            let id = rest.trim().trim_matches('"').trim_matches('\'');
            if id == "fedora" {
                return Ok(());
            }
            return Err(Error::internal("unsupported distro: fedora required"));
        }
    }
    Err(Error::internal("unsupported distro: os-release missing id"))
}

/// Extracts the source package name from a `SOURCERPM` string like
/// `xz-5.8.2-2.fc44.src.rpm` -> `Some("xz")`.
pub fn extract_source_rpm_name(sourcerpm: &str) -> Option<String> {
    if sourcerpm.is_empty() || sourcerpm == "(none)" {
        return None;
    }
    let stem = sourcerpm
        .strip_suffix(".src.rpm")
        .or_else(|| sourcerpm.strip_suffix(".nosrc.rpm"))
        .unwrap_or(sourcerpm);
    // Split off `-<release>` then `-<version>` from the right.
    let (ver_part, _rel) = stem.rsplit_once('-')?;
    let (name_part, _ver) = ver_part.rsplit_once('-')?;
    if name_part.is_empty() {
        None
    } else {
        Some(name_part.to_string())
    }
}

/// Parses tab-delimited `rpm -qa` output into [`InstalledPackage`] records.
///
/// Explicitly excludes `gpg-pubkey` pseudo-packages (`arch == "(none)"` or
/// `sourcerpm == "(none)"`).
pub fn parse_rpm_qa_output(text: &str) -> Result<Vec<InstalledPackage>> {
    let mut packages = Vec::new();
    for raw_line in text.lines() {
        if raw_line.len() > MAX_LINE_BYTES {
            return Err(Error::internal("rpm output line exceeds byte cap"));
        }
        if raw_line.is_empty() {
            continue;
        }
        let mut fields = raw_line.split('\t');
        let name = fields
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::internal("malformed rpm output: missing name"))?;
        let epoch_str = fields
            .next()
            .ok_or_else(|| Error::internal("malformed rpm output: missing epoch"))?;
        let version = fields
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::internal("malformed rpm output: missing version"))?;
        let release = fields
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::internal("malformed rpm output: missing release"))?;
        let arch = fields
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::internal("malformed rpm output: missing arch"))?;
        let sourcerpm = fields
            .next()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| Error::internal("malformed rpm output: missing sourcerpm"))?;
        if fields.next().is_some() {
            return Err(Error::internal(
                "malformed rpm output: unexpected extra field",
            ));
        }

        let epoch: u32 = epoch_str
            .parse()
            .map_err(|_| Error::internal("malformed rpm output: invalid epoch"))?;

        // Exclude RPM GPG public key pseudo-packages.
        if name == "gpg-pubkey" || arch == "(none)" || sourcerpm == "(none)" {
            continue;
        }

        if packages.len() >= MAX_PACKAGES {
            return Err(Error::internal("installed package count exceeds cap"));
        }

        let source_rpm_name = extract_source_rpm_name(sourcerpm);
        packages.push(InstalledPackage {
            name: name.to_string(),
            epoch,
            version: version.to_string(),
            release: release.to_string(),
            arch: arch.to_string(),
            sourcerpm: sourcerpm.to_string(),
            source_rpm_name,
        });
    }
    Ok(packages)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn os_release_gate_accepts_fedora_and_rejects_others() {
        assert!(
            check_os_release_fedora("NAME=\"Fedora Linux\"\nID=fedora\nVERSION_ID=44\n").is_ok()
        );
        assert!(check_os_release_fedora("ID=\"fedora\"\n").is_ok());
        assert!(check_os_release_fedora("ID=ubuntu\nVERSION_ID=\"24.04\"\n").is_err());
        assert!(check_os_release_fedora("NAME=Linux\n").is_err());
    }

    #[test]
    fn extract_source_rpm_name_handles_hyphens_and_none() {
        assert_eq!(
            extract_source_rpm_name("xkeyboard-config-2.47-1.fc44.src.rpm").as_deref(),
            Some("xkeyboard-config")
        );
        assert_eq!(
            extract_source_rpm_name("xz-5.8.2-2.fc44.src.rpm").as_deref(),
            Some("xz")
        );
        assert_eq!(extract_source_rpm_name("(none)"), None);
    }

    #[test]
    fn parse_rpm_qa_excludes_gpg_pubkey_and_parses_epoch() {
        let sample = "\
xz-libs\t1\t5.8.2\t2.fc44\tx86_64\txz-5.8.2-2.fc44.src.rpm
gpg-pubkey\t0\t36f612dcf27f7d1a48a835e4dbfcf71c6d9f90a6\t6786af3b\t(none)\t(none)
filesystem\t0\t3.18\t52.fc44\tx86_64\tfilesystem-3.18-52.fc44.src.rpm
";
        let pkgs = parse_rpm_qa_output(sample).expect("valid sample");
        assert_eq!(pkgs.len(), 2);
        assert_eq!(pkgs[0].name, "xz-libs");
        assert_eq!(pkgs[0].epoch, 1);
        assert_eq!(pkgs[0].source_rpm_name.as_deref(), Some("xz"));
        assert_eq!(pkgs[1].name, "filesystem");
    }

    #[test]
    fn parse_rpm_qa_rejects_invalid_epoch_or_columns() {
        assert!(
            parse_rpm_qa_output("pkg\tbad\t1.0\t1.fc44\tx86_64\tpkg-1.0-1.fc44.src.rpm").is_err()
        );
        assert!(parse_rpm_qa_output("pkg\t0\t1.0").is_err());
    }
}
