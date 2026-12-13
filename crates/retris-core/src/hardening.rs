//! Read-only `systemd` service hardening score model and parser (TASK-027).
//!
//! Parses JSON emitted by `systemd-analyze security --no-pager --json=short`
//! into deterministic, bounded [`HardeningReport`] values without mutating
//! system state or requiring elevated privileges.

use std::fmt::Write as _;

use serde::{Deserialize, Serialize};

use crate::error::{Error, Result};

/// Schema version for [`HardeningReport`].
pub const HARDENING_SCHEMA_VERSION: u32 = 1;

/// Maximum accepted stdout size from `systemd-analyze security` (4 MiB).
pub const MAX_HARDENING_JSON_BYTES: usize = 4_194_304;

/// Maximum number of unit entries accepted in a single report.
pub const MAX_HARDENING_UNITS: usize = 1024;

/// Maximum byte length of a validated `systemd` unit name.
pub const MAX_UNIT_NAME_LEN: usize = 128;

/// Hardening grade derived from `systemd-analyze security` exposure.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HardeningGrade {
    /// Exposure `<= 2.0` (`hardening_score >= 80`).
    Safe,
    /// Exposure `2.1..=6.0` (`hardening_score 40..=79`).
    Medium,
    /// Exposure `6.1..=8.5` (`hardening_score 15..=39`).
    Exposed,
    /// Exposure `> 8.5` (`hardening_score < 15`).
    Unsafe,
}

impl HardeningGrade {
    /// Maps exposure in tenths (`0..=100`) to a [`HardeningGrade`].
    pub fn from_exposure_tenths(tenths: u16) -> Self {
        match tenths {
            0..=20 => Self::Safe,
            21..=60 => Self::Medium,
            61..=85 => Self::Exposed,
            _ => Self::Unsafe,
        }
    }

    /// Returns the lowercase label for this grade.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Safe => "safe",
            Self::Medium => "medium",
            Self::Exposed => "exposed",
            Self::Unsafe => "unsafe",
        }
    }
}

/// Hardening evaluation for a single `systemd` unit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnitHardeningEntry {
    /// Unit name (e.g., `sshd.service`).
    pub unit: String,
    /// Exposure in tenths (`0..=100`, where `78` means `7.8`).
    pub exposure_tenths: u16,
    /// Deterministic hardening score (`0..=100`, higher is better hardened).
    pub hardening_score: u8,
    /// Predicate reported by `systemd-analyze` (e.g., `EXPOSED`, `SAFE`).
    pub predicate: String,
    /// Normalized [`HardeningGrade`].
    pub grade: HardeningGrade,
}

/// Bounded, deterministic `systemd` hardening report (`schema_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HardeningReport {
    /// Report schema version (`1`).
    pub schema_version: u32,
    /// Total number of units evaluated before any `--top` truncation.
    pub total_units: usize,
    /// Rounded mean `hardening_score` across all evaluated units (`0` if empty).
    pub average_score: u8,
    /// Count of units with [`HardeningGrade::Unsafe`].
    pub unsafe_count: usize,
    /// Count of units with [`HardeningGrade::Exposed`].
    pub exposed_count: usize,
    /// Evaluated unit entries, sorted lowest `hardening_score` first.
    pub units: Vec<UnitHardeningEntry>,
}

#[derive(Debug, Deserialize)]
struct RawSystemdUnit {
    unit: String,
    exposure: serde_json::Value,
    #[serde(default)]
    predicate: Option<String>,
}

/// Validates a user-supplied `--unit` name against a strict allowlist.
///
/// Accepts `1..=128` ASCII bytes matching `[A-Za-z0-9@._:-]`, never starting
/// with `-`, and never containing `/` or `..`.
pub fn validate_unit_name(unit: &str) -> Result<()> {
    let bytes = unit.as_bytes();
    if bytes.is_empty() || bytes.len() > MAX_UNIT_NAME_LEN {
        return Err(Error::usage("invalid unit name"));
    }
    if bytes[0] == b'-' || unit.contains("..") {
        return Err(Error::usage("invalid unit name"));
    }
    let all_allowed = bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'@' | b'.' | b'_' | b':' | b'-'));
    if !all_allowed {
        return Err(Error::usage("invalid unit name"));
    }
    Ok(())
}

fn entry_from_exposure(
    unit: String,
    exposure: f64,
    predicate: String,
) -> Result<UnitHardeningEntry> {
    if !(0.0..=10.0).contains(&exposure) {
        return Err(Error::internal("invalid systemd security json"));
    }
    let exposure_tenths = (exposure * 10.0).round() as u16;
    let hardening_score = 100u16.saturating_sub(exposure_tenths) as u8;
    Ok(UnitHardeningEntry {
        grade: HardeningGrade::from_exposure_tenths(exposure_tenths),
        unit,
        exposure_tenths,
        hardening_score,
        predicate,
    })
}

fn parse_exposure_value(value: &serde_json::Value) -> Result<f64> {
    let parsed = match value {
        serde_json::Value::Number(n) => n.as_f64(),
        serde_json::Value::String(s) => s.trim().parse::<f64>().ok(),
        _ => None,
    };
    match parsed {
        Some(v) if v.is_finite() => Ok(v),
        _ => Err(Error::internal("invalid systemd security json")),
    }
}

/// Parses `systemd-analyze security --no-pager --json=short` stdout into a
/// deterministic [`HardeningReport`].
pub fn parse_systemd_security_json(raw: &[u8]) -> Result<HardeningReport> {
    if raw.len() > MAX_HARDENING_JSON_BYTES {
        return Err(Error::internal(
            "systemd hardening output exceeds maximum size",
        ));
    }

    let raw_units: Vec<RawSystemdUnit> = serde_json::from_slice(raw)
        .map_err(|_| Error::internal("invalid systemd security json"))?;

    if raw_units.len() > MAX_HARDENING_UNITS {
        return Err(Error::internal(
            "systemd hardening unit count exceeds maximum limit",
        ));
    }

    let mut units = Vec::with_capacity(raw_units.len());
    let mut score_sum: u64 = 0;
    let mut unsafe_count: usize = 0;
    let mut exposed_count: usize = 0;

    for item in raw_units {
        if item.unit.trim().is_empty() {
            return Err(Error::internal("invalid systemd security json"));
        }
        let exposure = parse_exposure_value(&item.exposure)?;
        let entry = entry_from_exposure(item.unit, exposure, item.predicate.unwrap_or_default())?;
        let grade = entry.grade;
        let hardening_score = entry.hardening_score;

        score_sum += u64::from(hardening_score);
        match grade {
            HardeningGrade::Unsafe => unsafe_count += 1,
            HardeningGrade::Exposed => exposed_count += 1,
            HardeningGrade::Safe | HardeningGrade::Medium => {}
        }

        units.push(entry);
    }

    units.sort_by(|a, b| {
        a.hardening_score
            .cmp(&b.hardening_score)
            .then_with(|| a.unit.cmp(&b.unit))
    });

    let total_units = units.len();
    let average_score = if total_units == 0 {
        0
    } else {
        let total_u64 = total_units as u64;
        ((score_sum * 2 + total_u64) / (2 * total_u64)) as u8
    };

    Ok(HardeningReport {
        schema_version: HARDENING_SCHEMA_VERSION,
        total_units,
        average_score,
        unsafe_count,
        exposed_count,
        units,
    })
}

/// Parses the overall exposure line from single-unit text output:
/// `Overall exposure level for <unit>: <x.x> <PREDICATE> ...`.
/// `systemd-analyze security --json=short -- <unit>` returns per-check
/// entries without an overall value, so single-unit runs use text output.
pub fn parse_systemd_security_text_single(
    raw: &[u8],
    expected_unit: &str,
) -> Result<HardeningReport> {
    if raw.len() > MAX_HARDENING_JSON_BYTES {
        return Err(Error::internal(
            "systemd hardening output exceeds maximum size",
        ));
    }
    validate_unit_name(expected_unit)?;
    let text =
        std::str::from_utf8(raw).map_err(|_| Error::internal("invalid systemd security text"))?;
    let prefix = format!("Overall exposure level for {expected_unit}: ");
    for line in text.lines() {
        let Some(idx) = line.find(&prefix) else {
            continue;
        };
        let rest = &line[idx + prefix.len()..];
        let mut parts = rest.split_whitespace();
        let Some(exposure_s) = parts.next() else {
            return Err(Error::internal("invalid systemd security text"));
        };
        let Some(predicate) = parts.next() else {
            return Err(Error::internal("invalid systemd security text"));
        };
        let exposure = exposure_s
            .parse::<f64>()
            .map_err(|_| Error::internal("invalid systemd security text"))?;
        let entry =
            entry_from_exposure(expected_unit.to_string(), exposure, predicate.to_string())?;
        let is_unsafe = entry.grade == HardeningGrade::Unsafe;
        let is_exposed = entry.grade == HardeningGrade::Exposed;
        let score = entry.hardening_score;
        return Ok(HardeningReport {
            schema_version: HARDENING_SCHEMA_VERSION,
            total_units: 1,
            average_score: score,
            unsafe_count: usize::from(is_unsafe),
            exposed_count: usize::from(is_exposed),
            units: vec![entry],
        });
    }
    Err(Error::internal("invalid systemd security text"))
}

/// Returns a copy of `report` with `units` truncated to `top` while
/// preserving summary totals (`total_units`, `average_score`, counts).
pub fn apply_top_limit(report: &HardeningReport, top: usize) -> HardeningReport {
    HardeningReport {
        schema_version: report.schema_version,
        total_units: report.total_units,
        average_score: report.average_score,
        unsafe_count: report.unsafe_count,
        exposed_count: report.exposed_count,
        units: report.units.iter().take(top).cloned().collect(),
    }
}

/// Renders a deterministic human-readable text report.
pub fn render_hardening_text(report: &HardeningReport) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "systemd hardening report (schema_version={}, total_units={}, average_score={}, unsafe_count={}, exposed_count={})",
        report.schema_version,
        report.total_units,
        report.average_score,
        report.unsafe_count,
        report.exposed_count
    );

    if report.units.is_empty() {
        out.push_str("no units reported\n");
        return out;
    }

    out.push_str("SCORE  EXPOSURE  GRADE    UNIT\n");
    for entry in &report.units {
        let _ = writeln!(
            out,
            "{:>5}  {:>4}.{:<3}  {:<7}  {}",
            entry.hardening_score,
            entry.exposure_tenths / 10,
            entry.exposure_tenths % 10,
            entry.grade.as_str(),
            entry.unit
        );
    }
    out
}

/// Renders a deterministic pretty-printed RFC 8259 JSON report.
pub fn render_hardening_json(report: &HardeningReport) -> Result<String> {
    let mut json = serde_json::to_string_pretty(report)
        .map_err(|_| Error::internal("failed to serialize hardening report"))?;
    json.push('\n');
    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;

    #[test]
    fn parses_string_and_number_exposures_and_sorts_deterministically() {
        let raw = br#"[
            {"unit":"zebra.service","exposure":"7.8","predicate":"EXPOSED","happy":":-("},
            {"unit":"alpha.service","exposure":1.5,"predicate":"OK","happy":":-)"},
            {"unit":"beta.service","exposure":"7.8","predicate":"EXPOSED"},
            {"unit":"gamma.service","exposure":9.2,"predicate":"UNSAFE"},
            {"unit":"mid.service","exposure":"4.0","predicate":"MEDIUM"}
        ]"#;

        let report = parse_systemd_security_json(raw).expect("valid systemd security json");
        assert_eq!(report.schema_version, 1);
        assert_eq!(report.total_units, 5);
        // scores: gamma=8, beta=22, zebra=22, mid=60, alpha=85 -> sum=197 -> round(39.4)=39
        assert_eq!(report.average_score, 39);
        assert_eq!(report.unsafe_count, 1);
        assert_eq!(report.exposed_count, 2);

        let ordered_units: Vec<&str> = report.units.iter().map(|u| u.unit.as_str()).collect();
        assert_eq!(
            ordered_units,
            vec![
                "gamma.service",
                "beta.service",
                "zebra.service",
                "mid.service",
                "alpha.service"
            ]
        );
        assert_eq!(report.units[0].hardening_score, 8);
        assert_eq!(report.units[0].grade, HardeningGrade::Unsafe);
        assert_eq!(report.units[1].grade, HardeningGrade::Exposed);
        assert_eq!(report.units[3].grade, HardeningGrade::Medium);
        assert_eq!(report.units[4].grade, HardeningGrade::Safe);
    }

    #[test]
    fn grade_boundaries_match_specification() {
        assert_eq!(
            HardeningGrade::from_exposure_tenths(0),
            HardeningGrade::Safe
        );
        assert_eq!(
            HardeningGrade::from_exposure_tenths(20),
            HardeningGrade::Safe
        );
        assert_eq!(
            HardeningGrade::from_exposure_tenths(21),
            HardeningGrade::Medium
        );
        assert_eq!(
            HardeningGrade::from_exposure_tenths(60),
            HardeningGrade::Medium
        );
        assert_eq!(
            HardeningGrade::from_exposure_tenths(61),
            HardeningGrade::Exposed
        );
        assert_eq!(
            HardeningGrade::from_exposure_tenths(85),
            HardeningGrade::Exposed
        );
        assert_eq!(
            HardeningGrade::from_exposure_tenths(86),
            HardeningGrade::Unsafe
        );
        assert_eq!(
            HardeningGrade::from_exposure_tenths(100),
            HardeningGrade::Unsafe
        );
    }

    #[test]
    fn apply_top_limit_preserves_summary_totals() {
        let raw = br#"[
            {"unit":"a.service","exposure":"9.0","predicate":"UNSAFE"},
            {"unit":"b.service","exposure":"7.0","predicate":"EXPOSED"},
            {"unit":"c.service","exposure":"1.0","predicate":"OK"}
        ]"#;
        let full = parse_systemd_security_json(raw).expect("valid json");
        let sliced = apply_top_limit(&full, 1);
        assert_eq!(sliced.total_units, 3);
        assert_eq!(sliced.average_score, full.average_score);
        assert_eq!(sliced.unsafe_count, 1);
        assert_eq!(sliced.exposed_count, 1);
        assert_eq!(sliced.units.len(), 1);
        assert_eq!(sliced.units[0].unit, "a.service");
    }

    #[test]
    fn empty_array_produces_zero_summary() {
        let report = parse_systemd_security_json(b"[]").expect("empty json array");
        assert_eq!(report.total_units, 0);
        assert_eq!(report.average_score, 0);
        assert_eq!(report.unsafe_count, 0);
        assert_eq!(report.exposed_count, 0);
        assert!(report.units.is_empty());
        assert!(render_hardening_text(&report).contains("no units reported"));
    }

    #[test]
    fn rejects_oversized_bytes_and_unit_count() {
        let oversized = vec![b' '; MAX_HARDENING_JSON_BYTES + 1];
        let err = parse_systemd_security_json(&oversized).expect_err("oversized input must fail");
        assert_eq!(err.kind(), ErrorKind::Internal);

        let mut json = String::from("[");
        for i in 0..=MAX_HARDENING_UNITS {
            if i > 0 {
                json.push(',');
            }
            let _ = write!(json, r#"{{"unit":"u{i}.service","exposure":1.0}}"#);
        }
        json.push(']');
        let err =
            parse_systemd_security_json(json.as_bytes()).expect_err("too many units must fail");
        assert_eq!(err.kind(), ErrorKind::Internal);
    }

    #[test]
    fn rejects_malformed_json_empty_unit_and_non_finite_exposure() {
        for bad in [
            b"not-json".as_slice(),
            br#"[{"unit":"","exposure":"1.0"}]"#.as_slice(),
            br#"[{"unit":"sshd.service","exposure":"NaN"}]"#.as_slice(),
            br#"[{"unit":"sshd.service","exposure":"inf"}]"#.as_slice(),
            br#"[{"unit":"sshd.service","exposure":null}]"#.as_slice(),
        ] {
            let err = parse_systemd_security_json(bad).expect_err("bad json must fail");
            assert_eq!(err.kind(), ErrorKind::Internal);
        }
    }

    #[test]
    fn unit_name_validation_enforces_allowlist() {
        for valid in [
            "sshd.service",
            "user@1000.service",
            "systemd-journald.service",
            "foo_bar:1.socket",
        ] {
            assert!(validate_unit_name(valid).is_ok(), "should accept {valid}");
        }

        let too_long = "a".repeat(MAX_UNIT_NAME_LEN + 1);
        for invalid in [
            "",
            "-bad",
            "--version",
            "../etc/passwd",
            "foo/bar.service",
            "foo..bar.service",
            "sshd service",
            "sshd.service;id",
            too_long.as_str(),
        ] {
            let err = validate_unit_name(invalid).expect_err("invalid unit must fail");
            assert_eq!(err.kind(), ErrorKind::Usage, "for {invalid}");
        }
    }

    #[test]
    fn renders_text_and_json_deterministically() {
        let report = parse_systemd_security_json(
            br#"[{"unit":"sshd.service","exposure":"2.5","predicate":"OK"}]"#,
        )
        .expect("valid json");

        let text = render_hardening_text(&report);
        assert!(text.contains("schema_version=1, total_units=1, average_score=75"));
        assert!(text.contains("75     2.5    medium   sshd.service"));

        let json = render_hardening_json(&report).expect("json render");
        let roundtrip: HardeningReport = serde_json::from_str(&json).expect("valid json output");
        assert_eq!(roundtrip, report);
    }

    #[test]
    fn parses_overall_line_from_single_unit_text() {
        let raw: &[u8] =
            b" UMask=   desc   0.1\n\nOverall exposure level for sshd.service: 9.6 UNSAFE\n";
        let report = parse_systemd_security_text_single(raw, "sshd.service").expect("overall");
        assert_eq!(report.total_units, 1);
        assert_eq!(report.average_score, 4);
        assert_eq!(report.unsafe_count, 1);
        assert_eq!(report.units[0].exposure_tenths, 96);
        assert_eq!(report.units[0].predicate, "UNSAFE");
        assert_eq!(report.units[0].grade, HardeningGrade::Unsafe);
    }

    #[test]
    fn rejects_text_single_mismatch_missing_and_out_of_range() {
        for (raw, unit) in [
            (
                b"Overall exposure level for other.service: 1.0 OK".as_slice(),
                "sshd.service",
            ),
            (b"no overall line".as_slice(), "sshd.service"),
            (
                b"Overall exposure level for sshd.service: 10.1 UNSAFE".as_slice(),
                "sshd.service",
            ),
            (
                b"Overall exposure level for sshd.service: NaN UNSAFE".as_slice(),
                "sshd.service",
            ),
        ] {
            let err = parse_systemd_security_text_single(raw, unit).expect_err("must fail");
            assert_eq!(err.kind(), ErrorKind::Internal, "{raw:?}");
        }
        let err = parse_systemd_security_json(br#"[{"unit":"a.service","exposure":"10.5"}]"#)
            .expect_err("out of range");
        assert_eq!(err.kind(), ErrorKind::Internal);
    }
}
