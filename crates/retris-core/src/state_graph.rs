//! Local Security State Graph builder (TASK-028).
//!
//! Pure, deterministic join over already-collected evidence:
//! socket entries + owner pairs (TASK-007), installed packages and
//! findings (TASK-017), and the exact exe→RPM correlation rows
//! produced by `vuln::correlate_exposure` (TASK-019). No I/O, no
//! subprocess, no guessing: every edge is exact by construction,
//! and missing evidence is reported as counters, never inferred
//! relationships.

use std::collections::{BTreeMap, BTreeSet};

use serde::Serialize;

use crate::error::{Error, Result};
use crate::exposure::{
    exposure_class, sanitise_comm, OwnerPair, SocketEntry, SocketProtocol, MAX_REPORT_LINES,
    MAX_SOCKET_ENTRIES,
};
use crate::vuln::{ExposureCorrelationStatus, InstalledPackage, VulnReport, MAX_PACKAGES};

/// Report schema version.
pub const STATE_GRAPH_SCHEMA_VERSION: u32 = 1;

/// Maximum graph nodes (fail-closed, never truncated).
pub const MAX_GRAPH_NODES: usize = 20_000;

/// Maximum graph edges (fail-closed, never truncated).
pub const MAX_GRAPH_EDGES: usize = 100_000;

/// Node kind. Declaration order is the deterministic sort order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum NodeKind {
    Socket,
    Process,
    Package,
    Finding,
}

impl NodeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            NodeKind::Socket => "socket",
            NodeKind::Process => "process",
            NodeKind::Package => "package",
            NodeKind::Finding => "finding",
        }
    }
}

/// Edge kind. Declaration order is the deterministic sort order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    ProcessOwnsSocket,
    ProcessRunsPackage,
    FindingAffectsPackage,
    SocketExposedToFinding,
}

impl EdgeKind {
    pub fn as_str(self) -> &'static str {
        match self {
            EdgeKind::ProcessOwnsSocket => "process_owns_socket",
            EdgeKind::ProcessRunsPackage => "process_runs_package",
            EdgeKind::FindingAffectsPackage => "finding_affects_package",
            EdgeKind::SocketExposedToFinding => "socket_exposed_to_finding",
        }
    }
}

/// Listening/bound socket node payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SocketNode {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub exposure_class: String,
}

/// Owning process node payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ProcessNode {
    pub pid: u32,
    pub comm: String,
}

/// Package node payload (finding targets and exact exe-mapped only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PackageNode {
    pub nevra: String,
    pub name: String,
    pub source_rpm: String,
    pub arch: String,
}

/// Vulnerability finding node payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FindingNode {
    pub advisory_id: String,
    pub cve_ids: Vec<String>,
    pub severity: String,
    pub confidence: String,
    pub status: String,
}

/// One graph node. Exactly one payload field is `Some`, matching `kind`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphNode {
    pub id: String,
    pub kind: NodeKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub socket: Option<SocketNode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub process: Option<ProcessNode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub package: Option<PackageNode>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub finding: Option<FindingNode>,
}

/// One exact-evidence edge between two node IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphEdge {
    pub kind: EdgeKind,
    pub from_id: String,
    pub to_id: String,
    pub evidence: &'static str,
}

/// Provenance summary: what evidence the graph was built from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct GraphProvenance {
    pub packages_scanned: usize,
    pub findings: usize,
    pub correlation_status: String,
    pub report_status: String,
}

/// Summary counters. Unknown relationships are counts here, never edges.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize)]
pub struct GraphCounts {
    pub sockets: usize,
    pub processes: usize,
    pub packages: usize,
    pub findings: usize,
    pub edges: usize,
    pub packages_total: usize,
    pub unmapped_process_owners: usize,
    pub unmapped_correlated_sockets: usize,
    pub unknown_owner_sockets: usize,
}

/// Deterministic Local Security State Graph (`schema_version = 1`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct StateGraphReport {
    pub schema_version: u32,
    pub generated_from: GraphProvenance,
    pub counts: GraphCounts,
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

/// Optional vulnerability evidence. `None` means no advisory source
/// was supplied: the graph has no finding nodes and records
/// `correlation_status = "disabled"`, `report_status = "no_advisory_source"`.
pub struct VulnEvidence<'a> {
    pub report: &'a VulnReport,
    /// Exact exe path → owning packages (TASK-019 `rpm -qf` rows).
    pub exe_to_packages: &'a BTreeMap<String, Vec<InstalledPackage>>,
    /// PID → exe path (`Some` only when `/proc/<pid>/exe` resolved).
    pub pid_exe: &'a BTreeMap<u32, Option<String>>,
}

fn socket_id(protocol: SocketProtocol, local_addr: &str, local_port: u16) -> String {
    format!("socket:{}:{}:{}", protocol.as_str(), local_addr, local_port)
}

fn process_id(pid: u32) -> String {
    format!("process:{pid}")
}

fn package_id(nevra: &str) -> String {
    format!("package:{nevra}")
}

fn finding_id(nevra: &str, advisory_id: &str) -> String {
    format!("finding:{nevra}:{advisory_id}")
}

fn edge(kind: EdgeKind, from_id: String, to_id: String) -> GraphEdge {
    GraphEdge {
        kind,
        from_id,
        to_id,
        evidence: "exact",
    }
}

fn limits_error() -> Error {
    Error::internal("state graph exceeds resource limits")
}

/// Builds the deterministic state graph from collected evidence.
///
/// Inputs are already bounded upstream (`MAX_SOCKET_ENTRIES`,
/// `MAX_PACKAGES`, `MAX_EXE_PATHS`); this builder additionally
/// enforces [`MAX_GRAPH_NODES`] / [`MAX_GRAPH_EDGES`] and fails
/// closed instead of truncating. `packages` is the full installed
/// inventory (nodes are emitted selectively, see spec §1).
/// `unknown_owner_inodes` are socket inodes with no known owner.
pub fn build_state_graph(
    entries: &[SocketEntry],
    pairs: &[OwnerPair],
    unknown_owner_inodes: &[u64],
    packages: &[InstalledPackage],
    vuln: Option<&VulnEvidence<'_>>,
) -> Result<StateGraphReport> {
    if entries.len() > MAX_SOCKET_ENTRIES || pairs.len() > MAX_REPORT_LINES {
        return Err(limits_error());
    }
    if packages.len() > MAX_PACKAGES {
        return Err(limits_error());
    }

    let (
        provenance_packages,
        provenance_findings,
        vuln_report,
        correlation_status_str,
        report_status_str,
    ) = match vuln {
        Some(ev) => (
            ev.report.packages_scanned,
            ev.report.findings.len(),
            Some(ev.report),
            ev.report.exposure_correlation_status.as_str().to_owned(),
            ev.report.status.as_str().to_owned(),
        ),
        None => (
            packages.len(),
            0,
            None,
            ExposureCorrelationStatus::Disabled.as_str().to_owned(),
            "no_advisory_source".to_owned(),
        ),
    };

    // Socket nodes, keyed by inode for owner joins. Duplicate
    // inodes (same row streamed twice) collapse to one node.
    let mut inode_to_socket_id: BTreeMap<u64, String> = BTreeMap::new();
    let mut socket_nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    for entry in entries {
        let local_addr = entry.local.to_string();
        let id = socket_id(entry.protocol, &local_addr, entry.port);
        inode_to_socket_id
            .entry(entry.inode)
            .or_insert_with(|| id.clone());
        socket_nodes.entry(id.clone()).or_insert(GraphNode {
            id,
            kind: NodeKind::Socket,
            socket: Some(SocketNode {
                protocol: entry.protocol.as_str().to_owned(),
                local_addr,
                local_port: entry.port,
                exposure_class: exposure_class(&entry.local).as_str().to_owned(),
            }),
            process: None,
            package: None,
            finding: None,
        });
    }

    // Process nodes + ownership edges. Pairs are deduplicated by
    // (inode, pid); a pair on an unknown inode is skipped.
    let mut process_nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut edges: BTreeSet<(EdgeKind, String, String)> = BTreeSet::new();
    let mut seen_pairs: BTreeSet<(u64, u32)> = BTreeSet::new();
    for pair in pairs {
        if !seen_pairs.insert((pair.inode, pair.pid)) {
            continue;
        }
        let Some(sock_id) = inode_to_socket_id.get(&pair.inode) else {
            continue;
        };
        let pid_id = process_id(pair.pid);
        process_nodes.entry(pid_id.clone()).or_insert(GraphNode {
            id: pid_id.clone(),
            kind: NodeKind::Process,
            socket: None,
            process: Some(ProcessNode {
                pid: pair.pid,
                comm: sanitise_comm(&pair.comm),
            }),
            package: None,
            finding: None,
        });
        edges.insert((EdgeKind::ProcessOwnsSocket, pid_id, sock_id.clone()));
    }

    let unknown_owner_sockets = unknown_owner_inodes
        .iter()
        .filter(|inode| inode_to_socket_id.contains_key(inode))
        .count();

    // Package nodes: only finding targets or exact exe-mapped.
    let mut package_nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let add_package = |pkg: &InstalledPackage, package_nodes: &mut BTreeMap<String, GraphNode>| {
        let nevra = pkg.nevra();
        let id = package_id(&nevra);
        package_nodes.entry(id.clone()).or_insert(GraphNode {
            id,
            kind: NodeKind::Package,
            socket: None,
            process: None,
            package: Some(PackageNode {
                nevra,
                name: pkg.name.clone(),
                source_rpm: pkg.sourcerpm.clone(),
                arch: pkg.arch.clone(),
            }),
            finding: None,
        });
    };

    // Exact exe→package edges for socket-owning processes only.
    // A PID present in `pid_exe` (mapping attempted) whose exe is
    // unresolved or unmapped contributes no edge and is counted
    // once in `unmapped_process_owners`. A PID absent from the
    // map means mapping was not attempted (no `--correlate-exposure`)
    // and is not counted.
    let mut unmapped_pids: BTreeSet<u32> = BTreeSet::new();
    if let Some(ev) = vuln {
        for node in process_nodes.values() {
            let Some(proc_node) = &node.process else {
                continue;
            };
            let pid = proc_node.pid;
            let Some(exe_opt) = ev.pid_exe.get(&pid) else {
                continue;
            };
            let mapped = exe_opt
                .as_deref()
                .and_then(|exe| ev.exe_to_packages.get(exe))
                .filter(|pkgs| !pkgs.is_empty());
            match mapped {
                Some(pkgs) => {
                    for pkg in pkgs {
                        add_package(pkg, &mut package_nodes);
                        edges.insert((
                            EdgeKind::ProcessRunsPackage,
                            node.id.clone(),
                            package_id(&pkg.nevra()),
                        ));
                    }
                }
                None => {
                    unmapped_pids.insert(pid);
                }
            }
        }
    }

    // Finding nodes + affects edges + correlated-socket edges.
    let mut finding_nodes: BTreeMap<String, GraphNode> = BTreeMap::new();
    let mut unmapped_correlated_sockets = 0usize;
    if let Some(report) = vuln_report {
        for entry in &report.findings {
            let nevra = &entry.asset.package_nevra;
            let fid = finding_id(nevra, &entry.evidence.advisory_id);
            finding_nodes.entry(fid.clone()).or_insert(GraphNode {
                id: fid.clone(),
                kind: NodeKind::Finding,
                socket: None,
                process: None,
                package: None,
                finding: Some(FindingNode {
                    advisory_id: entry.evidence.advisory_id.clone(),
                    cve_ids: entry.finding.cve_ids.clone(),
                    severity: entry.finding.severity.as_str().to_owned(),
                    confidence: entry.finding.confidence.as_str().to_owned(),
                    status: report.status.as_str().to_owned(),
                }),
            });

            // Finding→package by NEVRA identity. The package payload
            // comes from the report asset (the exact matched row).
            let pkg_id = package_id(nevra);
            package_nodes.entry(pkg_id.clone()).or_insert(GraphNode {
                id: pkg_id.clone(),
                kind: NodeKind::Package,
                socket: None,
                process: None,
                package: Some(PackageNode {
                    nevra: nevra.clone(),
                    name: entry.asset.name.clone(),
                    source_rpm: entry.asset.source_rpm.clone(),
                    arch: entry.asset.arch.clone(),
                }),
                finding: None,
            });
            edges.insert((EdgeKind::FindingAffectsPackage, fid.clone(), pkg_id));

            // Socket→finding copied from TASK-019 correlation rows.
            // A correlated socket with no exact socket node is
            // counted, never guessed into existence.
            for ctx in &entry.risk_context.exposed_sockets {
                let sid = socket_id(
                    parse_protocol(&ctx.protocol),
                    &ctx.local_addr,
                    ctx.local_port,
                );
                if socket_nodes.contains_key(&sid) {
                    edges.insert((EdgeKind::SocketExposedToFinding, sid, fid.clone()));
                } else {
                    unmapped_correlated_sockets += 1;
                }
            }
        }
    }

    let mut nodes: Vec<GraphNode> = Vec::new();
    nodes.extend(socket_nodes.into_values());
    nodes.extend(process_nodes.into_values());
    nodes.extend(package_nodes.into_values());
    nodes.extend(finding_nodes.into_values());
    nodes.sort_by(|a, b| (a.kind, &a.id).cmp(&(b.kind, &b.id)));
    if nodes.len() > MAX_GRAPH_NODES {
        return Err(limits_error());
    }

    let mut edge_list: Vec<GraphEdge> = edges
        .into_iter()
        .map(|(kind, from_id, to_id)| edge(kind, from_id, to_id))
        .collect();
    edge_list.sort_by(|a, b| (a.kind, &a.from_id, &a.to_id).cmp(&(b.kind, &b.from_id, &b.to_id)));
    if edge_list.len() > MAX_GRAPH_EDGES {
        return Err(limits_error());
    }

    let count_kind = |kind: NodeKind| nodes.iter().filter(|n| n.kind == kind).count();
    let counts = GraphCounts {
        sockets: count_kind(NodeKind::Socket),
        processes: count_kind(NodeKind::Process),
        packages: count_kind(NodeKind::Package),
        findings: count_kind(NodeKind::Finding),
        edges: edge_list.len(),
        packages_total: packages.len(),
        unmapped_process_owners: unmapped_pids.len(),
        unmapped_correlated_sockets,
        unknown_owner_sockets,
    };

    Ok(StateGraphReport {
        schema_version: STATE_GRAPH_SCHEMA_VERSION,
        generated_from: GraphProvenance {
            packages_scanned: provenance_packages,
            findings: provenance_findings,
            correlation_status: correlation_status_str,
            report_status: report_status_str,
        },
        counts,
        nodes,
        edges: edge_list,
    })
}

fn parse_protocol(text: &str) -> SocketProtocol {
    match text {
        "tcp6" => SocketProtocol::Tcp6,
        "udp" => SocketProtocol::Udp,
        "udp6" => SocketProtocol::Udp6,
        _ => SocketProtocol::Tcp,
    }
}

/// Renders the deterministic text report.
pub fn render_state_graph_text(report: &StateGraphReport) -> String {
    use std::fmt::Write as _;
    let mut out = String::new();
    let _ = writeln!(
        out,
        "local security state graph (schema_version={}, sockets={}, processes={}, packages={}, findings={}, edges={}, packages_total={}, unmapped_process_owners={}, unmapped_correlated_sockets={}, unknown_owner_sockets={}, correlation_status={}, report_status={})",
        report.schema_version,
        report.counts.sockets,
        report.counts.processes,
        report.counts.packages,
        report.counts.findings,
        report.counts.edges,
        report.counts.packages_total,
        report.counts.unmapped_process_owners,
        report.counts.unmapped_correlated_sockets,
        report.counts.unknown_owner_sockets,
        report.generated_from.correlation_status,
        report.generated_from.report_status,
    );
    if report.nodes.is_empty() {
        let _ = writeln!(out, "no nodes reported");
        return out;
    }
    let _ = writeln!(out, "nodes:");
    for node in &report.nodes {
        match node.kind {
            NodeKind::Socket => {
                if let Some(s) = &node.socket {
                    let _ = writeln!(
                        out,
                        "  socket {} {}:{} exposure={}",
                        node.id, s.protocol, s.local_port, s.exposure_class
                    );
                }
            }
            NodeKind::Process => {
                if let Some(p) = &node.process {
                    let _ = writeln!(out, "  process {} comm={}", node.id, p.comm);
                }
            }
            NodeKind::Package => {
                if let Some(p) = &node.package {
                    let _ = writeln!(out, "  package {}", node.id);
                    let _ = p;
                }
            }
            NodeKind::Finding => {
                if let Some(f) = &node.finding {
                    let _ = writeln!(
                        out,
                        "  finding {} advisory={} severity={} confidence={} status={} cves={}",
                        node.id,
                        f.advisory_id,
                        f.severity,
                        f.confidence,
                        f.status,
                        f.cve_ids.join(",")
                    );
                }
            }
        }
    }
    if !report.edges.is_empty() {
        let _ = writeln!(out, "edges:");
        for e in &report.edges {
            let _ = writeln!(
                out,
                "  {} {} -> {} (evidence={})",
                e.kind.as_str(),
                e.from_id,
                e.to_id,
                e.evidence
            );
        }
    }
    out
}

/// Renders the RFC 8259 JSON report.
pub fn render_state_graph_json(report: &StateGraphReport) -> Result<String> {
    let mut json = serde_json::to_string_pretty(report)
        .map_err(|_| Error::internal("failed to serialize state graph report"))?;
    json.push('\n');
    Ok(json)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::error::ErrorKind;
    use crate::exposure::ExposureClass;
    use crate::vuln::report::MatchConfidenceKey as MCK;
    use crate::vuln::{
        Confidence, ExposedSocketContext, ReportStatus, Severity, VulnAsset, VulnEvidence as VE,
        VulnFindingDetail, VulnReportEntry, VulnRiskContext,
    };
    use std::collections::BTreeMap;
    use std::net::IpAddr;

    fn socket_entry(port: u16, inode: u64) -> SocketEntry {
        SocketEntry {
            protocol: SocketProtocol::Tcp,
            local: IpAddr::from([0, 0, 0, 0]),
            port,
            inode,
        }
    }

    fn pkg(name: &str, version: &str) -> InstalledPackage {
        InstalledPackage {
            name: name.to_owned(),
            epoch: 0,
            version: version.to_owned(),
            release: "1.fc44".to_owned(),
            arch: "x86_64".to_owned(),
            sourcerpm: format!("{name}-{version}-1.fc44.src.rpm"),
            source_rpm_name: Some(name.to_owned()),
        }
    }

    fn finding(nevra: &str, name: &str, with_socket: bool) -> VulnReportEntry {
        VulnReportEntry {
            asset: VulnAsset {
                package_nevra: nevra.to_owned(),
                name: name.to_owned(),
                source_rpm: format!("{name}-1-1.fc44.src.rpm"),
                arch: "x86_64".to_owned(),
            },
            evidence: VE {
                advisory_id: "FEDORA-2024-0001".to_owned(),
                source: "fedora".to_owned(),
                feed_timestamp: "2024-01-01T00:00:00Z".to_owned(),
                fixed_evr: "0:2-1.fc44".to_owned(),
            },
            finding: VulnFindingDetail {
                cve_ids: vec!["CVE-2024-0001".to_owned()],
                severity: Severity::High,
                confidence: Confidence::ExactDistroEvr,
            },
            risk_context: VulnRiskContext {
                staleness_warning: false,
                exposure_correlated: with_socket,
                local_binding_only: with_socket,
                exposed_sockets: if with_socket {
                    vec![ExposedSocketContext {
                        protocol: "tcp".to_owned(),
                        local_port: 22,
                        local_addr: "0.0.0.0".to_owned(),
                        pid: 100,
                        exposure_class: ExposureClass::Any.as_str().to_owned(),
                        process_comm: "sshd".to_owned(),
                        exe_deleted: false,
                        match_confidence: MCK("exact_executable_rpm"),
                    }]
                } else {
                    Vec::new()
                },
                kev: None,
                epss: None,
            },
        }
    }

    fn vuln_report(findings: Vec<VulnReportEntry>) -> VulnReport {
        VulnReport {
            distro: "fedora".to_owned(),
            distro_version: "44".to_owned(),
            source: "file".to_owned(),
            feed_timestamp: "2024-01-01T00:00:00Z".to_owned(),
            status: ReportStatus::Verified,
            staleness_warning: false,
            packages_scanned: 2,
            advisories_evaluated: 1,
            exposure_correlation_status: ExposureCorrelationStatus::Complete,
            unmapped_socket_owners: 0,
            correlation_counters: Default::default(),
            findings,
        }
    }

    #[test]
    fn builds_exact_edges_and_selective_packages() {
        let entries = vec![socket_entry(22, 42)];
        let pairs = vec![OwnerPair {
            inode: 42,
            pid: 100,
            comm: "sshd".to_owned(),
        }];
        let sshd = pkg("openssh-server", "1.0");
        let other = pkg("otherpkg", "9.9");
        let packages = vec![sshd.clone(), other];
        let report = vuln_report(vec![finding(&sshd.nevra(), "openssh-server", true)]);

        let mut exe_to_packages: BTreeMap<String, Vec<InstalledPackage>> = BTreeMap::new();
        exe_to_packages.insert("/usr/sbin/sshd".to_owned(), vec![sshd.clone()]);
        let mut pid_exe: BTreeMap<u32, Option<String>> = BTreeMap::new();
        pid_exe.insert(100, Some("/usr/sbin/sshd".to_owned()));

        let ev = VulnEvidence {
            report: &report,
            exe_to_packages: &exe_to_packages,
            pid_exe: &pid_exe,
        };
        let graph =
            build_state_graph(&entries, &pairs, &[], &packages, Some(&ev)).expect("graph builds");

        assert_eq!(graph.schema_version, 1);
        assert_eq!(graph.counts.sockets, 1);
        assert_eq!(graph.counts.processes, 1);
        assert_eq!(graph.counts.packages, 1, "otherpkg must not become a node");
        assert_eq!(graph.counts.findings, 1);
        assert_eq!(graph.counts.packages_total, 2);
        assert_eq!(graph.counts.unmapped_process_owners, 0);
        assert_eq!(graph.counts.unmapped_correlated_sockets, 0);

        let kinds: Vec<EdgeKind> = graph.edges.iter().map(|e| e.kind).collect();
        assert!(kinds.contains(&EdgeKind::ProcessOwnsSocket));
        assert!(kinds.contains(&EdgeKind::ProcessRunsPackage));
        assert!(kinds.contains(&EdgeKind::FindingAffectsPackage));
        assert!(kinds.contains(&EdgeKind::SocketExposedToFinding));
        assert!(graph.edges.iter().all(|e| e.evidence == "exact"));

        let json = render_state_graph_json(&graph).expect("json renders");
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"kind\": \"process_owns_socket\""));
        assert!(json.contains("\"kind\": \"socket_exposed_to_finding\""));
        let text = render_state_graph_text(&graph);
        assert!(text.contains("finding:finding:") || text.contains("finding:"));
        assert!(text.contains("socket_exposed_to_finding"));
    }

    #[test]
    fn no_evidence_for_unmapped_and_unknown() {
        let entries = vec![socket_entry(22, 42), socket_entry(80, 43)];
        let pairs = vec![OwnerPair {
            inode: 42,
            pid: 100,
            comm: "sshd".to_owned(),
        }];
        let sshd = pkg("openssh-server", "1.0");
        let packages = vec![sshd.clone()];
        // Correlated row points at port 9999: no such socket node.
        let mut ghost = finding(&sshd.nevra(), "openssh-server", true);
        ghost.risk_context.exposed_sockets[0].local_port = 9999;
        let report = vuln_report(vec![ghost]);

        let empty_map: BTreeMap<String, Vec<InstalledPackage>> = BTreeMap::new();
        let mut pid_exe: BTreeMap<u32, Option<String>> = BTreeMap::new();
        pid_exe.insert(100, None);
        let ev = VulnEvidence {
            report: &report,
            exe_to_packages: &empty_map,
            pid_exe: &pid_exe,
        };
        let graph =
            build_state_graph(&entries, &pairs, &[43], &packages, Some(&ev)).expect("graph builds");

        assert_eq!(graph.counts.unmapped_process_owners, 1);
        assert_eq!(graph.counts.unmapped_correlated_sockets, 1);
        assert_eq!(graph.counts.unknown_owner_sockets, 1);
        assert!(!graph
            .edges
            .iter()
            .any(|e| e.kind == EdgeKind::ProcessRunsPackage));
        assert!(!graph
            .edges
            .iter()
            .any(|e| e.kind == EdgeKind::SocketExposedToFinding));
    }

    #[test]
    fn without_advisories_is_honest() {
        let entries = vec![socket_entry(22, 42)];
        let packages = vec![pkg("openssh-server", "1.0")];
        let graph = build_state_graph(&entries, &[], &[42], &packages, None).expect("graph builds");
        assert_eq!(graph.counts.findings, 0);
        assert_eq!(graph.generated_from.report_status, "no_advisory_source");
        assert_eq!(graph.generated_from.correlation_status, "disabled");
        assert_eq!(graph.generated_from.packages_scanned, 1);
        assert_eq!(graph.counts.unknown_owner_sockets, 1);
        assert!(graph.edges.is_empty());
    }

    #[test]
    fn deterministic_and_deduped() {
        let entries = vec![socket_entry(22, 42), socket_entry(22, 42)];
        let pair = OwnerPair {
            inode: 42,
            pid: 100,
            comm: "sshd".to_owned(),
        };
        let pairs = vec![pair.clone(), pair];
        let g1 = build_state_graph(&entries, &pairs, &[], &[], None).expect("builds");
        let g2 = build_state_graph(&entries, &pairs, &[], &[], None).expect("builds");
        assert_eq!(g1, g2);
        assert_eq!(g1.counts.sockets, 1);
        assert_eq!(g1.counts.edges, 1);
        assert_eq!(
            render_state_graph_json(&g1).expect("json"),
            render_state_graph_json(&g2).expect("json")
        );
    }

    #[test]
    fn caps_fail_closed() {
        let too_many_packages: Vec<InstalledPackage> = (0..=MAX_PACKAGES)
            .map(|i| pkg(&format!("p{i}"), "1"))
            .collect();
        let err = build_state_graph(&[], &[], &[], &too_many_packages, None)
            .expect_err("oversized packages must fail");
        assert_eq!(err.kind(), ErrorKind::Internal);

        let too_many_entries: Vec<SocketEntry> = (0..=MAX_SOCKET_ENTRIES)
            .map(|i| socket_entry(i as u16 % 1024, i as u64))
            .collect();
        let err = build_state_graph(&too_many_entries, &[], &[], &[], None)
            .expect_err("oversized entries must fail");
        assert_eq!(err.kind(), ErrorKind::Internal);
    }
}
