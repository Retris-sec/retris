//! Vulnerability matching, staleness evaluation, deduplication, and rendering (TASK-017).

use std::cmp::Ordering;
use std::collections::BTreeMap;

use crate::error::{Error, Result};
use crate::vuln::advisory::{parse_rfc3339_utc, AdvisoryBundle, Severity};
use crate::vuln::evr::{compare_evr, Evr};
use crate::vuln::inventory::InstalledPackage;
use crate::vuln::{MAX_FUTURE_SKEW_SECS, STALE_FAIL_SECS, STALE_WARN_SECS};

/// Matching confidence level.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Confidence {
    ExactDistroEvr,
    SourceRpmMatch,
}

impl Confidence {
    pub fn as_str(self) -> &'static str {
        match self {
            Confidence::ExactDistroEvr => "exact_distro_evr",
            Confidence::SourceRpmMatch => "source_rpm_match",
        }
    }
}

/// Overall report freshness status.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportStatus {
    Verified,
    StaleWarning,
    StaleOverride,
}

impl ReportStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ReportStatus::Verified => "verified",
            ReportStatus::StaleWarning => "stale_warning",
            ReportStatus::StaleOverride => "stale_override",
        }
    }
}

/// Pillar 1 Asset representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnAsset {
    pub package_nevra: String,
    pub name: String,
    pub source_rpm: String,
    pub arch: String,
}

/// Pillar 1 Evidence representation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnEvidence {
    pub advisory_id: String,
    pub source: String,
    pub feed_timestamp: String,
    pub fixed_evr: String,
}

/// Finding detail.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnFindingDetail {
    pub cve_ids: Vec<String>,
    pub severity: Severity,
    pub confidence: Confidence,
}

/// Risk context (exposure correlation deferred to TASK-019).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnRiskContext {
    pub staleness_warning: bool,
    pub exposure_correlated: bool,
}

/// One deduplicated vulnerability finding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnReportEntry {
    pub asset: VulnAsset,
    pub evidence: VulnEvidence,
    pub finding: VulnFindingDetail,
    pub risk_context: VulnRiskContext,
}

/// Full offline vulnerability report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnReport {
    pub distro: String,
    pub distro_version: String,
    pub source: String,
    pub feed_timestamp: String,
    pub status: ReportStatus,
    pub staleness_warning: bool,
    pub packages_scanned: usize,
    pub advisories_evaluated: usize,
    pub findings: Vec<VulnReportEntry>,
}

/// Evaluates installed packages against a validated advisory bundle.
pub fn evaluate_vulnerabilities(
    packages: &[InstalledPackage],
    bundle: &AdvisoryBundle,
    now_utc_secs: i64,
    allow_stale: bool,
) -> Result<VulnReport> {
    let feed_secs = parse_rfc3339_utc(&bundle.generated_at_utc)?;
    if feed_secs - now_utc_secs > MAX_FUTURE_SKEW_SECS {
        return Err(Error::internal(
            "advisory bundle timestamp is too far in the future",
        ));
    }
    let age_secs = now_utc_secs.saturating_sub(feed_secs);
    let (status, staleness_warning) = if age_secs > STALE_FAIL_SECS {
        if !allow_stale {
            return Err(Error::internal(
                "unverified_stale: advisory bundle exceeds 30-day staleness limit",
            ));
        }
        (ReportStatus::StaleOverride, true)
    } else if age_secs > STALE_WARN_SECS {
        (ReportStatus::StaleWarning, true)
    } else {
        (ReportStatus::Verified, false)
    };

    // Deduplicate by deterministic key (advisory_id, package_nevra).
    let mut dedup: BTreeMap<(String, String), VulnReportEntry> = BTreeMap::new();

    for adv in &bundle.advisories {
        for aff in &adv.affected_packages {
            let fixed_evr = Evr {
                epoch: aff.fixed_epoch,
                version: aff.fixed_version.clone(),
                release: aff.fixed_release.clone(),
            };

            for pkg in packages {
                if let Some(ref req_arch) = aff.arch {
                    if !req_arch.is_empty() && req_arch != &pkg.arch && req_arch != "noarch" {
                        continue;
                    }
                }

                let confidence = if aff.name.as_deref() == Some(pkg.name.as_str()) {
                    Some(Confidence::ExactDistroEvr)
                } else if aff.source_rpm_name.is_some()
                    && aff.source_rpm_name == pkg.source_rpm_name
                {
                    Some(Confidence::SourceRpmMatch)
                } else {
                    None
                };

                let Some(conf) = confidence else {
                    continue;
                };

                if compare_evr(&pkg.evr(), &fixed_evr) == Ordering::Less {
                    let nevra = pkg.nevra();
                    let key = (adv.advisory_id.clone(), nevra.clone());
                    let entry = VulnReportEntry {
                        asset: VulnAsset {
                            package_nevra: nevra,
                            name: pkg.name.clone(),
                            source_rpm: pkg.sourcerpm.clone(),
                            arch: pkg.arch.clone(),
                        },
                        evidence: VulnEvidence {
                            advisory_id: adv.advisory_id.clone(),
                            source: bundle.source.clone(),
                            feed_timestamp: bundle.generated_at_utc.clone(),
                            fixed_evr: fixed_evr.format_evr(),
                        },
                        finding: VulnFindingDetail {
                            cve_ids: adv.cve_ids.clone(),
                            severity: adv.severity,
                            confidence: conf,
                        },
                        risk_context: VulnRiskContext {
                            staleness_warning,
                            exposure_correlated: false,
                        },
                    };
                    dedup
                        .entry(key)
                        .and_modify(|existing| {
                            // Prefer ExactDistroEvr over SourceRpmMatch on collision.
                            if existing.finding.confidence == Confidence::SourceRpmMatch
                                && entry.finding.confidence == Confidence::ExactDistroEvr
                            {
                                *existing = entry.clone();
                            }
                        })
                        .or_insert(entry);
                }
            }
        }
    }

    Ok(VulnReport {
        distro: bundle.distro.clone(),
        distro_version: bundle.distro_version.clone(),
        source: bundle.source.clone(),
        feed_timestamp: bundle.generated_at_utc.clone(),
        status,
        staleness_warning,
        packages_scanned: packages.len(),
        advisories_evaluated: bundle.advisories.len(),
        findings: dedup.into_values().collect(),
    })
}

/// Strips control characters and escape sequences for safe terminal text rendering.
pub fn sanitise_text(input: &str) -> String {
    input
        .chars()
        .map(|c| {
            if c.is_control() || c == '\x1b' {
                '?'
            } else {
                c
            }
        })
        .collect()
}

/// Renders the vulnerability report as deterministic human-readable text.
pub fn render_text(report: &VulnReport) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "retris vulnerability report (distro={} {}, source={}, feed_timestamp={}, status={}, staleness_warning={})\n",
        sanitise_text(&report.distro),
        sanitise_text(&report.distro_version),
        sanitise_text(&report.source),
        sanitise_text(&report.feed_timestamp),
        report.status.as_str(),
        report.staleness_warning,
    ));
    out.push_str(&format!(
        "packages_scanned={} advisories_evaluated={} findings={}\n",
        report.packages_scanned,
        report.advisories_evaluated,
        report.findings.len()
    ));
    for f in &report.findings {
        let cves = f
            .finding
            .cve_ids
            .iter()
            .map(|c| sanitise_text(c))
            .collect::<Vec<_>>()
            .join(",");
        out.push_str(&format!(
            "- [{}] {} asset={} fixed_evr={} cves={} confidence={}\n",
            f.finding.severity.as_str(),
            sanitise_text(&f.evidence.advisory_id),
            sanitise_text(&f.asset.package_nevra),
            sanitise_text(&f.evidence.fixed_evr),
            cves,
            f.finding.confidence.as_str(),
        ));
    }
    out
}

/// Renders the vulnerability report as deterministic JSON (no `serde_json` dependency).
pub fn render_json(report: &VulnReport) -> String {
    let mut out = String::from("{");
    push_json_kv_str(&mut out, "distro", &report.distro, true);
    push_json_kv_str(&mut out, "distro_version", &report.distro_version, false);
    push_json_kv_str(&mut out, "source", &report.source, false);
    push_json_kv_str(&mut out, "feed_timestamp", &report.feed_timestamp, false);
    push_json_kv_str(&mut out, "status", report.status.as_str(), false);
    out.push_str(&format!(
        ",\"staleness_warning\":{},\"packages_scanned\":{},\"advisories_evaluated\":{},\"findings\":[",
        report.staleness_warning, report.packages_scanned, report.advisories_evaluated
    ));
    for (idx, f) in report.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        out.push_str("{\"asset\":{");
        push_json_kv_str(&mut out, "package_nevra", &f.asset.package_nevra, true);
        push_json_kv_str(&mut out, "name", &f.asset.name, false);
        push_json_kv_str(&mut out, "source_rpm", &f.asset.source_rpm, false);
        push_json_kv_str(&mut out, "arch", &f.asset.arch, false);
        out.push_str("},\"evidence\":{");
        push_json_kv_str(&mut out, "advisory_id", &f.evidence.advisory_id, true);
        push_json_kv_str(&mut out, "source", &f.evidence.source, false);
        push_json_kv_str(
            &mut out,
            "feed_timestamp",
            &f.evidence.feed_timestamp,
            false,
        );
        push_json_kv_str(&mut out, "fixed_evr", &f.evidence.fixed_evr, false);
        out.push_str("},\"finding\":{\"cve_ids\":[");
        for (ci, cve) in f.finding.cve_ids.iter().enumerate() {
            if ci > 0 {
                out.push(',');
            }
            push_json_str(&mut out, cve);
        }
        out.push(']');
        push_json_kv_str(&mut out, "severity", f.finding.severity.as_str(), false);
        push_json_kv_str(&mut out, "confidence", f.finding.confidence.as_str(), false);
        out.push_str(&format!(
            "}},\"risk_context\":{{\"staleness_warning\":{},\"exposure_correlated\":{}}}}}",
            f.risk_context.staleness_warning, f.risk_context.exposure_correlated
        ));
    }
    out.push_str("]}\n");
    out
}

fn push_json_kv_str(out: &mut String, key: &str, val: &str, first: bool) {
    if !first {
        out.push(',');
    }
    push_json_str(out, key);
    out.push(':');
    push_json_str(out, val);
}

fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vuln::advisory::{parse_advisory_bundle, parse_rfc3339_utc};
    use crate::vuln::inventory::parse_rpm_qa_output;

    fn sample_bundle() -> AdvisoryBundle {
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
                  "source_rpm_name": "xz",
                  "fixed_epoch": 1,
                  "fixed_version": "5.8.3",
                  "fixed_release": "1.fc44"
                }
              ]
            }
          ]
        }"#;
        parse_advisory_bundle(json).expect("valid")
    }

    #[test]
    fn evaluates_and_deduplicates_and_checks_staleness() {
        let pkgs = parse_rpm_qa_output(
            "xz-libs\t1\t5.8.2\t2.fc44\tx86_64\txz-5.8.2-2.fc44.src.rpm\nxz\t1\t5.8.2\t2.fc44\tx86_64\txz-5.8.2-2.fc44.src.rpm\n",
        )
        .expect("pkgs");
        let bundle = sample_bundle();
        let now = parse_rfc3339_utc("2026-12-13T12:00:00Z").expect("now");
        let rep = evaluate_vulnerabilities(&pkgs, &bundle, now, false).expect("report");
        assert_eq!(rep.status, ReportStatus::Verified);
        assert!(!rep.staleness_warning);
        assert_eq!(rep.findings.len(), 2);

        // 8 days -> warning
        let warn_now = now + 8 * 86_400;
        let rep_warn = evaluate_vulnerabilities(&pkgs, &bundle, warn_now, false).expect("warn");
        assert_eq!(rep_warn.status, ReportStatus::StaleWarning);
        assert!(rep_warn.staleness_warning);

        // 31 days -> fail-closed unless allow_stale
        let fail_now = now + 31 * 86_400;
        assert!(evaluate_vulnerabilities(&pkgs, &bundle, fail_now, false).is_err());
        let rep_ov = evaluate_vulnerabilities(&pkgs, &bundle, fail_now, true).expect("override");
        assert_eq!(rep_ov.status, ReportStatus::StaleOverride);
        assert!(rep_ov.staleness_warning);
    }

    #[test]
    fn sanitise_text_strips_escape_sequences() {
        assert_eq!(sanitise_text("abc\x1b[31mdef\n"), "abc?[31mdef?");
    }
}
