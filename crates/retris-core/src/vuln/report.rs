//! Vulnerability matching, staleness evaluation, deduplication, and rendering (TASK-017).

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashMap};

use crate::error::{Error, Result};
use crate::exposure::{ExposureClass, SocketProtocol};
use crate::vuln::advisory::{parse_rfc3339_utc, AdvisoryBundle, Severity};
use crate::vuln::enrichment::EnrichmentRecord;
use crate::vuln::evr::{compare_evr, Evr};
use crate::vuln::inventory::{extract_source_rpm_name, InstalledPackage};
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

/// Exposure correlation status for the vulnerability report (TASK-019).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExposureCorrelationStatus {
    Disabled,
    Complete,
    PartialUnprivileged,
}

impl ExposureCorrelationStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            ExposureCorrelationStatus::Disabled => "disabled",
            ExposureCorrelationStatus::Complete => "complete",
            ExposureCorrelationStatus::PartialUnprivileged => "partial_unprivileged",
        }
    }
}

/// Confidence for executable-to-package correlation (no `comm`-only guessing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MatchConfidence {
    ExactExecutableRpm,
}

impl MatchConfidence {
    pub fn as_str(self) -> &'static str {
        match self {
            MatchConfidence::ExactExecutableRpm => "exact_executable_rpm",
        }
    }
}

/// Listening/bound socket context correlated to a vulnerable package (Pillar 1: local binding only).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExposedSocketContext {
    pub protocol: String,
    pub local_port: u16,
    pub local_addr: String,
    pub pid: u32,
    pub exposure_class: String,
    pub process_comm: String,
    pub exe_deleted: bool,
    pub match_confidence: MatchConfidenceKey,
}

/// Wrapper for deterministic ordering of `MatchConfidence`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct MatchConfidenceKey(pub &'static str);

/// Observed socket + owning PID executable path gathered by `retris-cli`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SocketExeObservation {
    pub protocol: SocketProtocol,
    pub local_addr: String,
    pub local_port: u16,
    pub exposure_class: ExposureClass,
    pub pid: u32,
    pub process_comm: String,
    pub exe_path: Option<String>,
    pub exe_deleted: bool,
}

/// Risk context attached to each vulnerability finding.
#[derive(Debug, Clone, PartialEq)]
pub struct VulnRiskContext {
    pub staleness_warning: bool,
    pub exposure_correlated: bool,
    pub local_binding_only: bool,
    pub exposed_sockets: Vec<ExposedSocketContext>,
    pub kev: Option<bool>,
    pub epss: Option<f64>,
}

/// One deduplicated vulnerability finding.
#[derive(Debug, Clone, PartialEq)]
pub struct VulnReportEntry {
    pub asset: VulnAsset,
    pub evidence: VulnEvidence,
    pub finding: VulnFindingDetail,
    pub risk_context: VulnRiskContext,
}

/// Split exposure-correlation counters matching the PostureScorecardV1
/// contract (`TASK-030`, `D-029` spec §8).
///
/// Counter units are kept explicit and are never summed across units:
/// owner counters count distinct PIDs; `unknown_owner_sockets` counts sockets.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CorrelationCounters {
    pub unmapped_socket_owners: usize,
    pub unknown_owner_sockets: usize,
    pub mapped_socket_owners: usize,
    pub collection_capped: bool,
}

/// Full offline vulnerability report.
#[derive(Debug, Clone, PartialEq)]
pub struct VulnReport {
    pub distro: String,
    pub distro_version: String,
    pub source: String,
    pub feed_timestamp: String,
    pub status: ReportStatus,
    pub staleness_warning: bool,
    pub packages_scanned: usize,
    pub advisories_evaluated: usize,
    pub exposure_correlation_status: ExposureCorrelationStatus,
    pub unmapped_socket_owners: usize,
    pub correlation_counters: CorrelationCounters,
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

    // Pre-index installed packages by name and source RPM name for O(P + A) lookup.
    let mut by_name: HashMap<&str, Vec<&InstalledPackage>> = HashMap::with_capacity(packages.len());
    let mut by_source_rpm: HashMap<&str, Vec<&InstalledPackage>> = HashMap::new();
    for pkg in packages {
        by_name.entry(pkg.name.as_str()).or_default().push(pkg);
        if let Some(ref srpm) = pkg.source_rpm_name {
            by_source_rpm.entry(srpm.as_str()).or_default().push(pkg);
        }
    }

    // Deduplicate by deterministic key (advisory_id, package_nevra).
    let mut dedup: BTreeMap<(String, String), VulnReportEntry> = BTreeMap::new();

    for adv in &bundle.advisories {
        for aff in &adv.affected_packages {
            let name_matches = aff.name.as_deref().and_then(|n| by_name.get(n));
            let srpm_matches = aff
                .source_rpm_name
                .as_deref()
                .and_then(|s| by_source_rpm.get(s));
            if name_matches.is_none() && srpm_matches.is_none() {
                continue;
            }

            let fixed_evr = Evr {
                epoch: aff.fixed_epoch,
                version: aff.fixed_version.clone(),
                release: aff.fixed_release.clone(),
            };

            let groups = [
                (name_matches, Confidence::ExactDistroEvr),
                (srpm_matches, Confidence::SourceRpmMatch),
            ];
            for (maybe_pkgs, conf) in groups {
                let Some(candidates) = maybe_pkgs else {
                    continue;
                };
                for &pkg in candidates {
                    if let Some(ref req_arch) = aff.arch {
                        if !req_arch.is_empty() && req_arch != &pkg.arch && req_arch != "noarch" {
                            continue;
                        }
                    }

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
                                local_binding_only: false,
                                exposed_sockets: Vec::new(),
                                kev: None,
                                epss: None,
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
        exposure_correlation_status: ExposureCorrelationStatus::Disabled,
        unmapped_socket_owners: 0,
        correlation_counters: CorrelationCounters::default(),
        findings: dedup.into_values().collect(),
    })
}

/// Correlates listening/bound socket observations with vulnerable packages using
/// exact executable-to-RPM ownership (never `comm`-only guessing).
pub fn correlate_exposure(
    report: &mut VulnReport,
    observations: &[SocketExeObservation],
    exe_to_packages: &BTreeMap<String, Vec<InstalledPackage>>,
    unknown_socket_count: usize,
) {
    correlate_exposure_with_cap(
        report,
        observations,
        exe_to_packages,
        unknown_socket_count,
        false,
    );
}

/// Same as [`correlate_exposure`], additionally recording whether collector
/// resource limits capped correlation inputs (`TASK-030`, spec §8).
pub fn correlate_exposure_with_cap(
    report: &mut VulnReport,
    observations: &[SocketExeObservation],
    exe_to_packages: &BTreeMap<String, Vec<InstalledPackage>>,
    unknown_socket_count: usize,
    collection_capped: bool,
) {
    let mut mapped_pids: BTreeSet<u32> = BTreeSet::new();
    let mut unmapped_pids: BTreeSet<u32> = BTreeSet::new();
    let mut mapped_observations: Vec<(&SocketExeObservation, &[InstalledPackage])> = Vec::new();

    for obs in observations {
        match obs.exe_path.as_deref() {
            Some(path) => match exe_to_packages.get(path) {
                Some(pkgs) if !pkgs.is_empty() => {
                    mapped_pids.insert(obs.pid);
                    mapped_observations.push((obs, pkgs.as_slice()));
                }
                _ => {
                    unmapped_pids.insert(obs.pid);
                }
            },
            None => {
                unmapped_pids.insert(obs.pid);
            }
        }
    }

    for entry in &mut report.findings {
        let finding_srpm = extract_source_rpm_name(&entry.asset.source_rpm);
        let mut matched: BTreeSet<ExposedSocketContext> = BTreeSet::new();

        for (obs, pkgs) in &mapped_observations {
            let pkg_matches = pkgs.iter().any(|pkg| {
                pkg.name == entry.asset.name
                    || (finding_srpm.is_some() && pkg.source_rpm_name == finding_srpm)
            });
            if pkg_matches {
                matched.insert(ExposedSocketContext {
                    protocol: obs.protocol.as_str().to_owned(),
                    local_port: obs.local_port,
                    local_addr: obs.local_addr.clone(),
                    pid: obs.pid,
                    exposure_class: obs.exposure_class.as_str().to_owned(),
                    process_comm: obs.process_comm.clone(),
                    exe_deleted: obs.exe_deleted,
                    match_confidence: MatchConfidenceKey(
                        MatchConfidence::ExactExecutableRpm.as_str(),
                    ),
                });
            }
        }

        entry.risk_context.local_binding_only = true;
        entry.risk_context.exposed_sockets = matched.into_iter().collect();
        entry.risk_context.exposure_correlated = !entry.risk_context.exposed_sockets.is_empty();
    }

    let unmapped_owner_count = unmapped_pids.len();
    let legacy_unmapped_total = unknown_socket_count.saturating_add(unmapped_owner_count);
    report.unmapped_socket_owners = legacy_unmapped_total;
    report.correlation_counters = CorrelationCounters {
        unmapped_socket_owners: unmapped_owner_count,
        unknown_owner_sockets: unknown_socket_count,
        mapped_socket_owners: mapped_pids.len(),
        collection_capped,
    };
    report.exposure_correlation_status =
        if unknown_socket_count > 0 || unmapped_owner_count > 0 || collection_capped {
            ExposureCorrelationStatus::PartialUnprivileged
        } else {
            ExposureCorrelationStatus::Complete
        };
}

/// Attaches optional local KEV/EPSS enrichment metadata to matching findings.
pub fn apply_enrichment(report: &mut VulnReport, enrichment: &BTreeMap<String, EnrichmentRecord>) {
    for entry in &mut report.findings {
        let mut matched_any = false;
        let mut any_kev = false;
        let mut max_epss: Option<f64> = None;

        for cve in &entry.finding.cve_ids {
            if let Some(rec) = enrichment.get(cve) {
                matched_any = true;
                any_kev |= rec.kev;
                if let Some(score) = rec.epss {
                    max_epss = Some(match max_epss {
                        Some(prev) => prev.max(score),
                        None => score,
                    });
                }
            }
        }

        if matched_any {
            entry.risk_context.kev = Some(any_kev);
            entry.risk_context.epss = max_epss;
        }
    }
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
        "packages_scanned={} advisories_evaluated={} findings={} exposure_correlation={} unmapped_socket_owners={}\n",
        report.packages_scanned,
        report.advisories_evaluated,
        report.findings.len(),
        report.exposure_correlation_status.as_str(),
        report.unmapped_socket_owners,
    ));
    for f in &report.findings {
        let cves = f
            .finding
            .cve_ids
            .iter()
            .map(|c| sanitise_text(c))
            .collect::<Vec<_>>()
            .join(",");
        let kev_str = match f.risk_context.kev {
            Some(v) => v.to_string(),
            None => "none".to_owned(),
        };
        let epss_str = match f.risk_context.epss {
            Some(v) => format!("{v:.4}"),
            None => "none".to_owned(),
        };
        out.push_str(&format!(
            "- [{}] {} asset={} fixed_evr={} cves={} confidence={} exposed_sockets={} local_binding_only={} kev={} epss={}\n",
            f.finding.severity.as_str(),
            sanitise_text(&f.evidence.advisory_id),
            sanitise_text(&f.asset.package_nevra),
            sanitise_text(&f.evidence.fixed_evr),
            cves,
            f.finding.confidence.as_str(),
            f.risk_context.exposed_sockets.len(),
            f.risk_context.local_binding_only,
            kev_str,
            epss_str,
        ));
        for sock in &f.risk_context.exposed_sockets {
            out.push_str(&format!(
                "  socket={}/{}:{} class={} pid={} comm={} exe_deleted={} match={}\n",
                sanitise_text(&sock.protocol),
                sanitise_text(&sock.local_addr),
                sock.local_port,
                sanitise_text(&sock.exposure_class),
                sock.pid,
                sanitise_text(&sock.process_comm),
                sock.exe_deleted,
                sock.match_confidence.0,
            ));
        }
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
    push_json_kv_str(
        &mut out,
        "exposure_correlation_status",
        report.exposure_correlation_status.as_str(),
        false,
    );
    out.push_str(&format!(
        ",\"staleness_warning\":{},\"packages_scanned\":{},\"advisories_evaluated\":{},\"unmapped_socket_owners\":{},\"findings\":[",
        report.staleness_warning,
        report.packages_scanned,
        report.advisories_evaluated,
        report.unmapped_socket_owners,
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
            "}},\"risk_context\":{{\"staleness_warning\":{},\"exposure_correlated\":{},\"local_binding_only\":{},\"exposed_sockets\":[",
            f.risk_context.staleness_warning,
            f.risk_context.exposure_correlated,
            f.risk_context.local_binding_only,
        ));
        for (si, sock) in f.risk_context.exposed_sockets.iter().enumerate() {
            if si > 0 {
                out.push(',');
            }
            out.push('{');
            push_json_kv_str(&mut out, "protocol", &sock.protocol, true);
            push_json_kv_str(&mut out, "local_addr", &sock.local_addr, false);
            out.push_str(&format!(",\"local_port\":{}", sock.local_port));
            push_json_kv_str(&mut out, "exposure_class", &sock.exposure_class, false);
            out.push_str(&format!(",\"pid\":{}", sock.pid));
            push_json_kv_str(&mut out, "process_comm", &sock.process_comm, false);
            out.push_str(&format!(",\"exe_deleted\":{}", sock.exe_deleted));
            push_json_kv_str(&mut out, "match_confidence", sock.match_confidence.0, false);
            out.push('}');
        }
        let kev_json = match f.risk_context.kev {
            Some(true) => "true",
            Some(false) => "false",
            None => "null",
        };
        let epss_json = match f.risk_context.epss {
            Some(v) if v.is_finite() => format!("{v}"),
            _ => "null".to_owned(),
        };
        out.push_str(&format!("],\"kev\":{kev_json},\"epss\":{epss_json}}}}}"));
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

    #[test]
    fn correlates_exact_exe_and_handles_unprivileged_and_enrichment() {
        let pkgs =
            parse_rpm_qa_output("xz-libs\t1\t5.8.2\t2.fc44\tx86_64\txz-5.8.2-2.fc44.src.rpm\n")
                .expect("pkgs");
        let bundle = sample_bundle();
        let now = parse_rfc3339_utc("2026-12-13T12:00:00Z").expect("now");
        let mut rep = evaluate_vulnerabilities(&pkgs, &bundle, now, false).expect("report");
        assert_eq!(
            rep.exposure_correlation_status,
            ExposureCorrelationStatus::Disabled
        );

        let observations = vec![
            SocketExeObservation {
                protocol: SocketProtocol::Tcp,
                local_addr: "0.0.0.0".to_owned(),
                local_port: 8080,
                exposure_class: ExposureClass::Any,
                pid: 100,
                process_comm: "xz-daemon".to_owned(),
                exe_path: Some("/usr/bin/xz-daemon".to_owned()),
                exe_deleted: true,
            },
            // EACCES unreadable exe on PID 200 -> must NOT guess from comm "xz-libs".
            SocketExeObservation {
                protocol: SocketProtocol::Tcp,
                local_addr: "127.0.0.1".to_owned(),
                local_port: 9000,
                exposure_class: ExposureClass::Loopback,
                pid: 200,
                process_comm: "xz-libs".to_owned(),
                exe_path: None,
                exe_deleted: false,
            },
        ];
        let mut exe_map = BTreeMap::new();
        exe_map.insert("/usr/bin/xz-daemon".to_owned(), pkgs.clone());

        correlate_exposure(&mut rep, &observations, &exe_map, 1);
        assert_eq!(
            rep.exposure_correlation_status,
            ExposureCorrelationStatus::PartialUnprivileged
        );
        // 1 unknown socket + 1 unreadable exe PID (200)
        assert_eq!(rep.unmapped_socket_owners, 2);
        let f = &rep.findings[0];
        assert!(f.risk_context.exposure_correlated);
        assert!(f.risk_context.local_binding_only);
        assert_eq!(f.risk_context.exposed_sockets.len(), 1);
        assert!(f.risk_context.exposed_sockets[0].exe_deleted);
        assert_eq!(f.risk_context.exposed_sockets[0].pid, 100);

        let mut enrich = BTreeMap::new();
        enrich.insert(
            "CVE-2026-1234".to_owned(),
            EnrichmentRecord {
                cve_id: "CVE-2026-1234".to_owned(),
                kev: true,
                epss: Some(0.875),
            },
        );
        apply_enrichment(&mut rep, &enrich);
        assert_eq!(rep.findings[0].risk_context.kev, Some(true));
        assert_eq!(rep.findings[0].risk_context.epss, Some(0.875));

        let txt = render_text(&rep);
        assert!(txt.contains("exposure_correlation=partial_unprivileged"));
        assert!(txt.contains("local_binding_only=true"));
        assert!(txt.contains("exe_deleted=true"));
        assert!(txt.contains("kev=true epss=0.8750"));

        let js = render_json(&rep);
        assert!(js.contains("\"exposure_correlation_status\":\"partial_unprivileged\""));
        assert!(js.contains("\"unmapped_socket_owners\":2"));
        assert!(js.contains("\"local_binding_only\":true"));
        assert!(js.contains("\"kev\":true,\"epss\":0.875"));
    }

    #[test]
    fn split_correlation_counters_disabled_partial_complete_and_capped() {
        let pkgs =
            parse_rpm_qa_output("xz-libs\t0\t5.6.0\t1.fc44\tx86_64\txz-5.6.0-1.fc44.src.rpm\n")
                .expect("pkgs");
        let bundle = sample_bundle();
        let now = parse_rfc3339_utc("2026-12-13T12:05:00Z").expect("valid time");

        // Disabled (default after evaluate_vulnerabilities)
        let disabled = evaluate_vulnerabilities(&pkgs, &bundle, now, false).expect("eval");
        assert_eq!(
            disabled.exposure_correlation_status,
            ExposureCorrelationStatus::Disabled
        );
        assert_eq!(
            disabled.correlation_counters,
            CorrelationCounters::default()
        );

        // Partial with distinct mapped/unmapped PIDs and unknown sockets
        let mut partial = disabled.clone();
        let obs = vec![
            SocketExeObservation {
                protocol: SocketProtocol::Tcp,
                local_addr: "0.0.0.0".to_owned(),
                local_port: 443,
                exposure_class: ExposureClass::Any,
                pid: 100,
                process_comm: "xz-daemon".to_owned(),
                exe_path: Some("/usr/bin/xz-daemon".to_owned()),
                exe_deleted: false,
            },
            SocketExeObservation {
                protocol: SocketProtocol::Tcp6,
                local_addr: "::".to_owned(),
                local_port: 8443,
                exposure_class: ExposureClass::Any,
                pid: 100, // same PID, must count once
                process_comm: "xz-daemon".to_owned(),
                exe_path: Some("/usr/bin/xz-daemon".to_owned()),
                exe_deleted: false,
            },
            SocketExeObservation {
                protocol: SocketProtocol::Tcp,
                local_addr: "127.0.0.1".to_owned(),
                local_port: 9000,
                exposure_class: ExposureClass::Loopback,
                pid: 200,
                process_comm: "other".to_owned(),
                exe_path: None,
                exe_deleted: false,
            },
            SocketExeObservation {
                protocol: SocketProtocol::Tcp,
                local_addr: "127.0.0.1".to_owned(),
                local_port: 9001,
                exposure_class: ExposureClass::Loopback,
                pid: 200, // same unmapped PID, must count once
                process_comm: "other".to_owned(),
                exe_path: Some("/usr/bin/unmapped".to_owned()),
                exe_deleted: false,
            },
        ];
        let mut exe_map = BTreeMap::new();
        exe_map.insert("/usr/bin/xz-daemon".to_owned(), pkgs.clone());
        correlate_exposure_with_cap(&mut partial, &obs, &exe_map, 3, false);
        assert_eq!(
            partial.exposure_correlation_status,
            ExposureCorrelationStatus::PartialUnprivileged
        );
        assert_eq!(partial.unmapped_socket_owners, 4); // legacy: 3 unknown sockets + 1 PID
        assert_eq!(
            partial.correlation_counters,
            CorrelationCounters {
                unmapped_socket_owners: 1,
                unknown_owner_sockets: 3,
                mapped_socket_owners: 1,
                collection_capped: false,
            }
        );

        // Capped with zero unmapped/unknown still forces PartialUnprivileged
        let mut capped = disabled.clone();
        correlate_exposure_with_cap(&mut capped, &obs[..2], &exe_map, 0, true);
        assert_eq!(
            capped.exposure_correlation_status,
            ExposureCorrelationStatus::PartialUnprivileged
        );
        assert_eq!(
            capped.correlation_counters,
            CorrelationCounters {
                unmapped_socket_owners: 0,
                unknown_owner_sockets: 0,
                mapped_socket_owners: 1,
                collection_capped: true,
            }
        );

        // Complete
        let mut complete = disabled;
        correlate_exposure_with_cap(&mut complete, &obs[..2], &exe_map, 0, false);
        assert_eq!(
            complete.exposure_correlation_status,
            ExposureCorrelationStatus::Complete
        );
        assert_eq!(complete.unmapped_socket_owners, 0);
        assert_eq!(
            complete.correlation_counters,
            CorrelationCounters {
                unmapped_socket_owners: 0,
                unknown_owner_sockets: 0,
                mapped_socket_owners: 1,
                collection_capped: false,
            }
        );
    }
}
