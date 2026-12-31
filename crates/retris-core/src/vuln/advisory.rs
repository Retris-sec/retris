//! Offline advisory bundle schema and validation (TASK-017).
//!
//! Uses the bounded `serde-saphyr` YAML path plus JSON fallback.

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::vuln::{MAX_ADVISORY_BUNDLE_BYTES, MAX_ADVISORY_RECORDS};

/// Supported advisory bundle schema version.
pub const ADVISORY_SCHEMA_VERSION: u32 = 1;

/// Advisory severity classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}

impl Severity {
    /// Returns canonical lowercase label.
    pub fn as_str(self) -> &'static str {
        match self {
            Severity::Critical => "critical",
            Severity::High => "high",
            Severity::Medium => "medium",
            Severity::Low => "low",
            Severity::Unknown => "unknown",
        }
    }
}

/// Affected package specification within an advisory.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AffectedPackage {
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub source_rpm_name: Option<String>,
    pub fixed_epoch: u32,
    pub fixed_version: String,
    pub fixed_release: String,
    #[serde(default)]
    pub arch: Option<String>,
}

/// One security advisory record.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryRecord {
    pub advisory_id: String,
    pub cve_ids: Vec<String>,
    pub severity: Severity,
    pub affected_packages: Vec<AffectedPackage>,
}

/// Top-level offline advisory bundle (`schema_version: 1`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvisoryBundle {
    pub schema_version: u32,
    pub source: String,
    pub generated_at_utc: String,
    pub distro: String,
    pub distro_version: String,
    pub advisories: Vec<AdvisoryRecord>,
}

/// Parses and validates an untrusted offline advisory bundle (JSON or YAML).
pub fn parse_advisory_bundle(bytes: &[u8]) -> Result<AdvisoryBundle> {
    if bytes.len() > MAX_ADVISORY_BUNDLE_BYTES {
        return Err(Error::internal("advisory bundle exceeds size limit"));
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| Error::internal("advisory bundle is not valid utf-8"))?;

    let bundle: AdvisoryBundle = if text.trim_start().starts_with('{') {
        serde_json::from_str(text).or_else(|_| crate::yaml::from_yaml_slice(bytes))
    } else {
        crate::yaml::from_yaml_slice(bytes)
    }
    .map_err(|_| Error::internal("malformed advisory bundle"))?;

    if bundle.schema_version != ADVISORY_SCHEMA_VERSION {
        return Err(Error::internal(
            "unsupported advisory bundle schema version",
        ));
    }
    if bundle.source.trim().is_empty() {
        return Err(Error::internal("advisory bundle missing source"));
    }
    if bundle.distro.trim() != "fedora" {
        return Err(Error::internal("unsupported advisory bundle distro"));
    }
    if bundle.distro_version.trim().is_empty() {
        return Err(Error::internal("advisory bundle missing distro version"));
    }
    parse_rfc3339_utc(&bundle.generated_at_utc)?;

    if bundle.advisories.len() > MAX_ADVISORY_RECORDS {
        return Err(Error::internal("advisory bundle record count exceeds cap"));
    }

    for adv in &bundle.advisories {
        if adv.advisory_id.trim().is_empty() {
            return Err(Error::internal("advisory record missing advisory_id"));
        }
        if adv.cve_ids.is_empty() || adv.cve_ids.iter().any(|c| c.trim().is_empty()) {
            return Err(Error::internal("advisory record has invalid cve_ids"));
        }
        if adv.affected_packages.is_empty() {
            return Err(Error::internal("advisory record missing affected_packages"));
        }
        for pkg in &adv.affected_packages {
            let has_name = pkg.name.as_deref().is_some_and(|s| !s.trim().is_empty());
            let has_src = pkg
                .source_rpm_name
                .as_deref()
                .is_some_and(|s| !s.trim().is_empty());
            if !has_name && !has_src {
                return Err(Error::internal(
                    "affected package requires name or source_rpm_name",
                ));
            }
            if pkg.fixed_version.trim().is_empty() || pkg.fixed_release.trim().is_empty() {
                return Err(Error::internal(
                    "affected package missing fixed version/release",
                ));
            }
        }
    }

    Ok(bundle)
}

/// Parses an RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`) into Unix epoch seconds.
pub fn parse_rfc3339_utc(ts: &str) -> Result<i64> {
    let b = ts.as_bytes();
    // Exact minimal UTC format: YYYY-MM-DDTHH:MM:SSZ (20 bytes)
    // Also allow optional fractional seconds before `Z`.
    if b.len() < 20
        || b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
    {
        return Err(Error::internal("invalid utc timestamp format"));
    }
    if !ts.ends_with('Z') {
        return Err(Error::internal("timestamp must end with utc Z"));
    }
    let year: i64 = ts[0..4]
        .parse()
        .map_err(|_| Error::internal("invalid timestamp year"))?;
    let month: u32 = ts[5..7]
        .parse()
        .map_err(|_| Error::internal("invalid timestamp month"))?;
    let day: u32 = ts[8..10]
        .parse()
        .map_err(|_| Error::internal("invalid timestamp day"))?;
    let hour: u32 = ts[11..13]
        .parse()
        .map_err(|_| Error::internal("invalid timestamp hour"))?;
    let minute: u32 = ts[14..16]
        .parse()
        .map_err(|_| Error::internal("invalid timestamp minute"))?;
    let second: u32 = ts[17..19]
        .parse()
        .map_err(|_| Error::internal("invalid timestamp second"))?;

    if b.len() > 20 {
        if b[19] != b'.' || b.len() == 21 {
            return Err(Error::internal("invalid timestamp fractional seconds"));
        }
        if !b[20..b.len() - 1].iter().all(|c| c.is_ascii_digit()) {
            return Err(Error::internal("invalid timestamp fractional digits"));
        }
    }

    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return Err(Error::internal("timestamp component out of range"));
    }
    let max_day = days_in_month(year, month);
    if day == 0 || day > max_day {
        return Err(Error::internal("timestamp day out of range"));
    }

    let days = days_from_civil(year, month as i64, day as i64);
    Ok(days * 86_400 + i64::from(hour) * 3_600 + i64::from(minute) * 60 + i64::from(second))
}

fn is_leap_year(y: i64) -> bool {
    (y % 4 == 0 && y % 100 != 0) || (y % 400 == 0)
}

fn days_in_month(y: i64, m: u32) -> u32 {
    match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(y) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

/// Howard Hinnant's civil-from-days inverse (days since 1970-01-01).
fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_rfc3339_utc_valid_and_invalid() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Ok(0));
        assert_eq!(parse_rfc3339_utc("2026-12-13T00:00:00Z"), Ok(1_797_120_000));
        assert!(parse_rfc3339_utc("2026-12-13T00:00:00.123Z").is_ok());
        assert!(parse_rfc3339_utc("2026-02-29T00:00:00Z").is_err());
        assert!(parse_rfc3339_utc("2026-12-13T00:00:00+07:00").is_err());
    }

    #[test]
    fn parse_advisory_bundle_accepts_valid_json_and_rejects_bad_schema() {
        let json = br#"{
          "schema_version": 1,
          "source": "fedora-updateinfo-subset",
          "generated_at_utc": "2026-12-13T00:00:00Z",
          "distro": "fedora",
          "distro_version": "44",
          "advisories": [
            {
              "advisory_id": "FEDORA-2026-0001",
              "cve_ids": ["CVE-2026-1234"],
              "severity": "High",
              "affected_packages": [
                {
                  "name": "xz-libs",
                  "fixed_epoch": 1,
                  "fixed_version": "5.8.3",
                  "fixed_release": "1.fc44"
                }
              ]
            }
          ]
        }"#;
        let bundle = parse_advisory_bundle(json).expect("valid bundle");
        assert_eq!(bundle.advisories.len(), 1);

        let bad_ver = br#"{"schema_version":2,"source":"s","generated_at_utc":"2026-12-13T00:00:00Z","distro":"fedora","distro_version":"44","advisories":[]}"#;
        assert!(parse_advisory_bundle(bad_ver).is_err());
    }

    #[test]
    fn parses_advisory_record_cap_and_rejects_cap_plus_one() {
        let mut yaml = String::from(
            "schema_version: 1\nsource: local\ngenerated_at_utc: '2026-12-13T00:00:00Z'\ndistro: fedora\ndistro_version: '40'\nadvisories:\n",
        );
        for i in 0..MAX_ADVISORY_RECORDS {
            yaml.push_str(&format!(
                "  - advisory_id: FEDORA-{i:05}\n    cve_ids: [CVE-2026-{i:05}]\n    severity: Low\n    affected_packages:\n      - name: pkg\n        source_rpm_name: pkg\n        arch: x86_64\n        fixed_epoch: 0\n        fixed_version: '1'\n        fixed_release: '1'\n"
            ));
        }
        let parsed = parse_advisory_bundle(yaml.as_bytes()).expect("50k records fit");
        assert_eq!(parsed.advisories.len(), MAX_ADVISORY_RECORDS);
        yaml.push_str(
            "  - advisory_id: FEDORA-over\n    cve_ids: [CVE-2026-over]\n    severity: Low\n    affected_packages:\n      - name: pkg\n        source_rpm_name: pkg\n        arch: x86_64\n        fixed_epoch: 0\n        fixed_version: '1'\n        fixed_release: '1'\n",
        );
        assert!(parse_advisory_bundle(yaml.as_bytes()).is_err());
    }
}
