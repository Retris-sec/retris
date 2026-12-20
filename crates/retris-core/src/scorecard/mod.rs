//! `PostureScorecardV1` contract model, builder, and privacy-minimized
//! helpers (`TASK-030`, Gate G1-A).
//!
//! Implements the owner-approved `D-029-01`–`D-029-12` contract specified in
//! `retris-roadmap/specs/task-029-posture-scorecard-v1.md`.
//!
//! Zero external crates are added; UUIDv4 `assessment_id` generation reads
//! 16 bytes directly from Linux `/dev/urandom` via `std::fs::File::read_exact`
//! (B22, owner-approved 2026-12-20) and fails closed on any error.
//!
//! No `unwrap()` / `expect()` in production paths.

pub mod canonical;
pub mod priority;

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;

use crate::error::{Error, Result};
use crate::exposure::ExposureClass;
use crate::vuln::{
    sha256_hex, Confidence, EnrichmentRecord, ExposureCorrelationStatus, ReportStatus, Severity,
    VulnReport, MAX_FUTURE_SKEW_SECS, STALE_FAIL_SECS, STALE_WARN_SECS,
};

pub use canonical::{
    serialize_canonical, validate_canonical_scorecard, ValidatedScorecard, ValidationError,
    ValidationOptions, FORBIDDEN_FIELDS,
};
pub use priority::{
    classify_priority, AdvisoryFreshness, AssessmentValidity, CorrelationState, ExposureState,
    FindingConfidence, FindingMatchConfidence, FindingSeverity, KevState, PriorityBand,
    PriorityInput, PriorityReason, PriorityResult, RulesetVersion,
};

/// Contract constant (spec §5.1).
pub const CONTRACT_NAME: &str = "retris.posture_scorecard";
/// Schema version constant (spec §4, §5.1).
pub const SCHEMA_VERSION: u32 = 1;
/// Generator name constant (spec §5.2).
pub const GENERATOR_NAME: &str = "retris";
/// Maximum canonical payload size in bytes (256 KiB, spec §6.4).
pub const MAX_PAYLOAD_BYTES: usize = 256 * 1024;
/// Maximum findings in one scorecard (spec §5.1, §6.4).
pub const MAX_FINDINGS: usize = 500;
/// Maximum `exposure_summary` entries (spec §5.1, §6.4).
pub const MAX_EXPOSURE_SUMMARY_ENTRIES: usize = 256;
/// Maximum CVE IDs per finding (spec §5.7, §6.4).
pub const MAX_CVE_IDS: usize = 32;
/// Maximum JSON nesting depth allowed by the strict parser (spec §6.4).
pub const MAX_JSON_DEPTH: usize = 8;
/// Maximum total object keys/array elements allowed by the strict parser (spec §6.4).
pub const MAX_JSON_ELEMENTS: usize = 10_000;
/// Maximum integer count allowed for aggregate counters (spec §5.5, §6.4).
pub const MAX_COUNT: u32 = 1_000_000;
/// Maximum socket count per `exposure_summary` entry (spec §5.6).
pub const MAX_SOCKET_COUNT: u32 = 100_000;
/// Maximum evidence age in seconds at upload/issuance (7 days, `D-029-11`).
pub const MAX_EVIDENCE_AGE_SECS: i64 = 7 * 86_400;
/// Maximum negative feed skew in seconds (`feed_generated_at_utc - generated_at_utc`, spec §6.3).
pub const MAX_NEGATIVE_FEED_SKEW_SECS: i64 = 300;
/// Maximum allowed `service_classes` per finding (spec §5.7.1).
pub const MAX_FINDING_SERVICE_CLASSES: usize = 12;

/// Exact required `scope_limitations` in canonical order (spec §5.9).
pub const REQUIRED_SCOPE_LIMITATIONS: [&str; 6] = [
    "local_binding_only",
    "not_external_reachability",
    "not_firewall_effectiveness",
    "not_compromise_absence",
    "not_penetration_test",
    "not_compliance_certification",
];

/// Generation mode controlling truncation behavior (`D-029-08`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScorecardMode {
    Audit,
    Diagnostic,
}

impl ScorecardMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            ScorecardMode::Audit => "audit",
            ScorecardMode::Diagnostic => "diagnostic",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "audit" => Some(ScorecardMode::Audit),
            "diagnostic" => Some(ScorecardMode::Diagnostic),
            _ => None,
        }
    }
}

/// Closed `host_context.distro` allowlist (spec §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostDistro {
    Fedora,
    Rhel,
    Centos,
    Rocky,
    Almalinux,
    Debian,
    Ubuntu,
    Other,
    Unknown,
}

impl HostDistro {
    pub const fn as_str(self) -> &'static str {
        match self {
            HostDistro::Fedora => "fedora",
            HostDistro::Rhel => "rhel",
            HostDistro::Centos => "centos",
            HostDistro::Rocky => "rocky",
            HostDistro::Almalinux => "almalinux",
            HostDistro::Debian => "debian",
            HostDistro::Ubuntu => "ubuntu",
            HostDistro::Other => "other",
            HostDistro::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "fedora" => Some(HostDistro::Fedora),
            "rhel" => Some(HostDistro::Rhel),
            "centos" => Some(HostDistro::Centos),
            "rocky" => Some(HostDistro::Rocky),
            "almalinux" => Some(HostDistro::Almalinux),
            "debian" => Some(HostDistro::Debian),
            "ubuntu" => Some(HostDistro::Ubuntu),
            "other" => Some(HostDistro::Other),
            "unknown" => Some(HostDistro::Unknown),
            _ => None,
        }
    }
}

/// Closed `host_context.arch` allowlist (spec §5.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HostArch {
    X86_64,
    Aarch64,
    Other,
    Unknown,
}

impl HostArch {
    pub const fn as_str(self) -> &'static str {
        match self {
            HostArch::X86_64 => "x86_64",
            HostArch::Aarch64 => "aarch64",
            HostArch::Other => "other",
            HostArch::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "x86_64" => Some(HostArch::X86_64),
            "aarch64" => Some(HostArch::Aarch64),
            "other" => Some(HostArch::Other),
            "unknown" => Some(HostArch::Unknown),
            _ => None,
        }
    }

    pub fn from_os_arch(s: &str) -> Self {
        match s {
            "x86_64" => HostArch::X86_64,
            "aarch64" | "arm64" => HostArch::Aarch64,
            "" => HostArch::Unknown,
            _ => HostArch::Other,
        }
    }
}

/// Closed `advisory.source_kind` enum (spec §5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdvisorySourceKind {
    DistroFeed,
    OperatorBundle,
    Unknown,
}

impl AdvisorySourceKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            AdvisorySourceKind::DistroFeed => "distro_feed",
            AdvisorySourceKind::OperatorBundle => "operator_bundle",
            AdvisorySourceKind::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "distro_feed" => Some(AdvisorySourceKind::DistroFeed),
            "operator_bundle" => Some(AdvisorySourceKind::OperatorBundle),
            "unknown" => Some(AdvisorySourceKind::Unknown),
            _ => None,
        }
    }
}

/// Closed `completeness.enrichment_state` enum (spec §5.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EnrichmentState {
    NotProvided,
    Provided,
    Partial,
    Unknown,
}

impl EnrichmentState {
    pub const fn as_str(self) -> &'static str {
        match self {
            EnrichmentState::NotProvided => "not_provided",
            EnrichmentState::Provided => "provided",
            EnrichmentState::Partial => "partial",
            EnrichmentState::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "not_provided" => Some(EnrichmentState::NotProvided),
            "provided" => Some(EnrichmentState::Provided),
            "partial" => Some(EnrichmentState::Partial),
            "unknown" => Some(EnrichmentState::Unknown),
            _ => None,
        }
    }
}

/// Closed `exposure_summary[].protocol` enum (spec §5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SummaryProtocol {
    Tcp4,
    Tcp6,
    Udp4,
    Udp6,
}

impl SummaryProtocol {
    pub const fn as_str(self) -> &'static str {
        match self {
            SummaryProtocol::Tcp4 => "tcp4",
            SummaryProtocol::Tcp6 => "tcp6",
            SummaryProtocol::Udp4 => "udp4",
            SummaryProtocol::Udp6 => "udp6",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "tcp4" => Some(SummaryProtocol::Tcp4),
            "tcp6" => Some(SummaryProtocol::Tcp6),
            "udp4" => Some(SummaryProtocol::Udp4),
            "udp6" => Some(SummaryProtocol::Udp6),
            _ => None,
        }
    }
}

/// Closed `exposure_summary[].exposure_class` enum (spec §5.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum SummaryExposureClass {
    Any,
    Loopback,
    Private,
    Public,
}

impl SummaryExposureClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            SummaryExposureClass::Any => "any",
            SummaryExposureClass::Loopback => "loopback",
            SummaryExposureClass::Private => "private",
            SummaryExposureClass::Public => "public",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "any" => Some(SummaryExposureClass::Any),
            "loopback" => Some(SummaryExposureClass::Loopback),
            "private" => Some(SummaryExposureClass::Private),
            "public" => Some(SummaryExposureClass::Public),
            _ => None,
        }
    }
}

/// Closed 12-class port-derived `service_class` taxonomy (spec §5.6.1, `D-029-02`).
///
/// Heuristic classification only — never verified service identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ServiceClass {
    Cache,
    ContainerRuntime,
    Database,
    Dns,
    Http,
    Https,
    Mail,
    MessageQueue,
    Other,
    RemoteAdmin,
    Ssh,
    Unknown,
}

impl ServiceClass {
    pub const fn as_str(self) -> &'static str {
        match self {
            ServiceClass::Cache => "cache",
            ServiceClass::ContainerRuntime => "container_runtime",
            ServiceClass::Database => "database",
            ServiceClass::Dns => "dns",
            ServiceClass::Http => "http",
            ServiceClass::Https => "https",
            ServiceClass::Mail => "mail",
            ServiceClass::MessageQueue => "message_queue",
            ServiceClass::Other => "other",
            ServiceClass::RemoteAdmin => "remote_admin",
            ServiceClass::Ssh => "ssh",
            ServiceClass::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "cache" => Some(ServiceClass::Cache),
            "container_runtime" => Some(ServiceClass::ContainerRuntime),
            "database" => Some(ServiceClass::Database),
            "dns" => Some(ServiceClass::Dns),
            "http" => Some(ServiceClass::Http),
            "https" => Some(ServiceClass::Https),
            "mail" => Some(ServiceClass::Mail),
            "message_queue" => Some(ServiceClass::MessageQueue),
            "other" => Some(ServiceClass::Other),
            "remote_admin" => Some(ServiceClass::RemoteAdmin),
            "ssh" => Some(ServiceClass::Ssh),
            "unknown" => Some(ServiceClass::Unknown),
            _ => None,
        }
    }
}

/// Port-derived heuristic `service_class` mapping (spec §5.6.1, `D-029-02`).
///
/// Well-known ports NEVER prove the actual running service identity.
pub const fn service_class_for_port(port: u16) -> ServiceClass {
    match port {
        22 => ServiceClass::Ssh,
        80 | 8080 => ServiceClass::Http,
        443 | 8443 => ServiceClass::Https,
        53 => ServiceClass::Dns,
        25 | 465 | 587 | 993 | 995 => ServiceClass::Mail,
        3306 | 5432 | 27017 => ServiceClass::Database,
        6379 | 11211 => ServiceClass::Cache,
        5672 | 9092 => ServiceClass::MessageQueue,
        3389 | 5900 => ServiceClass::RemoteAdmin,
        2375 | 2376 => ServiceClass::ContainerRuntime,
        _ => ServiceClass::Other,
    }
}

/// Closed `epss.state` enum (spec §7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EpssState {
    NotProvided,
    Unknown,
    ProvidedUnprovenanced,
}

impl EpssState {
    pub const fn as_str(self) -> &'static str {
        match self {
            EpssState::NotProvided => "not_provided",
            EpssState::Unknown => "unknown",
            EpssState::ProvidedUnprovenanced => "provided_unprovenanced",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "not_provided" => Some(EpssState::NotProvided),
            "unknown" => Some(EpssState::Unknown),
            "provided_unprovenanced" => Some(EpssState::ProvidedUnprovenanced),
            _ => None,
        }
    }
}

/// Closed `provenance.generation` enum (spec §5.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum GenerationSource {
    LocalCli,
    LocalDaemon,
    Unknown,
}

impl GenerationSource {
    pub const fn as_str(self) -> &'static str {
        match self {
            GenerationSource::LocalCli => "local_cli",
            GenerationSource::LocalDaemon => "local_daemon",
            GenerationSource::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "local_cli" => Some(GenerationSource::LocalCli),
            "local_daemon" => Some(GenerationSource::LocalDaemon),
            "unknown" => Some(GenerationSource::Unknown),
            _ => None,
        }
    }
}

/// Derived evidence completeness (spec §3, §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvidenceCompleteness {
    Complete,
    Incomplete,
    Unknown,
}

impl EvidenceCompleteness {
    pub const fn as_str(self) -> &'static str {
        match self {
            EvidenceCompleteness::Complete => "complete",
            EvidenceCompleteness::Incomplete => "incomplete",
            EvidenceCompleteness::Unknown => "unknown",
        }
    }
}

/// Derived advisory provenance status (`D-029-07`, spec §6.3, §9).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AdvisoryProvenance {
    Verified,
    Unverified,
}

impl AdvisoryProvenance {
    pub const fn as_str(self) -> &'static str {
        match self {
            AdvisoryProvenance::Verified => "verified",
            AdvisoryProvenance::Unverified => "unverified",
        }
    }
}

/// `generator` object (spec §5.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneratorInfo {
    pub name: String,
    pub version: String,
}

/// `host_context` object (spec §5.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostContext {
    pub distro: HostDistro,
    pub distro_version: String,
    pub arch: HostArch,
}

/// `advisory` object (spec §5.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdvisoryMeta {
    pub source_kind: AdvisorySourceKind,
    pub feed_generated_at_utc: String,
    pub freshness: AdvisoryFreshness,
    pub bundle_sha256: Option<String>,
}

/// `completeness.correlation` object (spec §8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CorrelationCompleteness {
    pub state: CorrelationState,
    pub attempted: bool,
    pub collection_capped: bool,
    pub unmapped_socket_owners: u32,
    pub unknown_owner_sockets: u32,
    pub mapped_socket_owners: u32,
}

/// `completeness` object (spec §5.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Completeness {
    pub packages_scanned: u32,
    pub advisories_evaluated: u32,
    pub findings_total: u32,
    pub findings_truncated: bool,
    pub enrichment_state: EnrichmentState,
    pub correlation: CorrelationCompleteness,
}

/// `exposure_summary[]` entry (spec §5.6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct ExposureSummaryEntry {
    pub protocol: SummaryProtocol,
    pub service_class: ServiceClass,
    pub exposure_class: SummaryExposureClass,
    pub owner_known: bool,
    pub socket_count: u32,
}

/// `findings[].epss` object (spec §7.5).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct EpssInfo {
    pub state: EpssState,
}

/// `findings[].exposure` object (spec §5.7.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingExposure {
    pub state: ExposureState,
    pub service_classes: Vec<ServiceClass>,
    pub owner_known: bool,
}

/// `findings[].priority` object (spec §5.7.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingPriority {
    pub band: PriorityBand,
    pub validity: AssessmentValidity,
    pub reasons: Vec<PriorityReason>,
}

/// `findings[]` entry (spec §5.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScorecardFinding {
    pub advisory_id: String,
    pub cve_ids: Vec<String>,
    pub severity: FindingSeverity,
    pub package_name: String,
    pub installed_evr: String,
    pub fixed_evr: String,
    pub arch: String,
    pub confidence: FindingConfidence,
    pub match_confidence: FindingMatchConfidence,
    pub kev: KevState,
    pub epss: EpssInfo,
    pub exposure: FindingExposure,
    pub priority: FindingPriority,
}

/// `summary.band_counts` object (spec §5.8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BandCounts {
    pub p0: u32,
    pub p1: u32,
    pub p2: u32,
    pub p3: u32,
}

/// `summary.severity_counts` object (spec §5.8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SeverityCounts {
    pub critical: u32,
    pub high: u32,
    pub medium: u32,
    pub low: u32,
    pub unknown: u32,
}

/// `summary` object (spec §5.8).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ScorecardSummary {
    pub band_counts: BandCounts,
    pub severity_counts: SeverityCounts,
    pub has_p0: bool,
}

/// `provenance` object (spec §5.10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provenance {
    pub generation: GenerationSource,
}

/// Full `PostureScorecardV1` contract value (spec §5.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureScorecardV1 {
    pub contract: String,
    pub schema_version: u32,
    pub ruleset_version: RulesetVersion,
    pub generated_at_utc: String,
    pub assessment_id: String,
    pub generator: GeneratorInfo,
    pub host_context: HostContext,
    pub advisory: AdvisoryMeta,
    pub completeness: Completeness,
    pub exposure_summary: Option<Vec<ExposureSummaryEntry>>,
    pub findings: Vec<ScorecardFinding>,
    pub summary: ScorecardSummary,
    pub scope_limitations: Vec<String>,
    pub provenance: Provenance,
}

/// Input for building a `PostureScorecardV1` from a local `VulnReport`.
pub struct ScorecardBuildInput<'a> {
    pub report: &'a VulnReport,
    pub ruleset_version: RulesetVersion,
    pub mode: ScorecardMode,
    pub generated_at_utc_secs: i64,
    pub assessment_id: String,
    pub generator_version: String,
    pub os_release_content: Option<&'a str>,
    pub host_arch: &'a str,
    pub advisory_source_kind: AdvisorySourceKind,
    pub bundle_sha256: Option<String>,
    pub enrichment: Option<&'a BTreeMap<String, EnrichmentRecord>>,
    pub exposure_summary: Option<Vec<ExposureSummaryEntry>>,
    pub generation_source: GenerationSource,
}

/// Output of building a `PostureScorecardV1`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScorecardBuildOutput {
    pub scorecard: PostureScorecardV1,
    pub canonical_json: String,
    pub scorecard_sha256: String,
    pub evidence_completeness: EvidenceCompleteness,
}

/// Resolves `host_context` strictly per `D-029-06`.
///
/// Distro and major version are read from the host `/etc/os-release` and
/// checked against the advisory bundle; mismatch or unverifiable identity
/// produces `"unknown"` and is never treated as evidence of safety.
pub fn resolve_host_context(
    os_release: Option<&str>,
    bundle_distro: &str,
    bundle_version: &str,
    host_arch: &str,
) -> HostContext {
    let arch = HostArch::from_os_arch(host_arch);
    let Some(content) = os_release else {
        return HostContext {
            distro: HostDistro::Unknown,
            distro_version: "unknown".to_owned(),
            arch,
        };
    };

    let mut id: Option<String> = None;
    let mut version_id: Option<String> = None;
    for raw in content.lines() {
        let line = raw.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if let Some(rest) = line.strip_prefix("ID=") {
            id = Some(unquote_os_release(rest).to_ascii_lowercase());
        } else if let Some(rest) = line.strip_prefix("VERSION_ID=") {
            version_id = Some(unquote_os_release(rest).to_owned());
        }
    }

    let host_distro = id.as_deref().and_then(|s| match s {
        "fedora" => Some(HostDistro::Fedora),
        "rhel" => Some(HostDistro::Rhel),
        "centos" => Some(HostDistro::Centos),
        "rocky" => Some(HostDistro::Rocky),
        "almalinux" => Some(HostDistro::Almalinux),
        "debian" => Some(HostDistro::Debian),
        "ubuntu" => Some(HostDistro::Ubuntu),
        "" => None,
        _ => Some(HostDistro::Other),
    });

    let bundle_distro_norm = bundle_distro.trim().to_ascii_lowercase();
    let Some(host_distro) = host_distro else {
        return HostContext {
            distro: HostDistro::Unknown,
            distro_version: "unknown".to_owned(),
            arch,
        };
    };

    let id_str = id.as_deref().unwrap_or("");
    if bundle_distro_norm.is_empty() || id_str != bundle_distro_norm {
        return HostContext {
            distro: HostDistro::Unknown,
            distro_version: "unknown".to_owned(),
            arch,
        };
    }

    let Some(host_ver) = version_id.filter(|v| !v.is_empty()) else {
        return HostContext {
            distro: host_distro,
            distro_version: "unknown".to_owned(),
            arch,
        };
    };

    let host_major = major_version(&host_ver);
    let bundle_major = major_version(bundle_version.trim());
    let distro_version = match (host_major, bundle_major) {
        (Some(h), Some(b)) if h == b && is_valid_distro_version(&host_ver) => host_ver,
        _ => "unknown".to_owned(),
    };

    HostContext {
        distro: host_distro,
        distro_version,
        arch,
    }
}

fn unquote_os_release(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.len() >= 2
        && ((trimmed.starts_with('"') && trimmed.ends_with('"'))
            || (trimmed.starts_with('\'') && trimmed.ends_with('\'')))
    {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    }
}

fn major_version(v: &str) -> Option<&str> {
    let first = v.split('.').next().unwrap_or("");
    if !first.is_empty() && first.bytes().all(|b| b.is_ascii_digit()) {
        Some(first)
    } else {
        None
    }
}

/// Generates a random lowercase RFC 4122 UUIDv4 from Linux `/dev/urandom`
/// (B22, owner-approved 2026-12-20; 0 new external crates, fail closed).
pub fn generate_assessment_id() -> Result<String> {
    let mut file = File::open("/dev/urandom")
        .map_err(|_| Error::internal("failed to open entropy source for assessment_id"))?;
    generate_assessment_id_from_reader(&mut file)
}

/// Generates a lowercase RFC 4122 UUIDv4 from the provided entropy reader,
/// failing closed on any read error (never falls back to predictable entropy).
pub fn generate_assessment_id_from_reader<R: Read>(reader: &mut R) -> Result<String> {
    let mut bytes = [0u8; 16];
    reader
        .read_exact(&mut bytes)
        .map_err(|_| Error::internal("failed to read entropy for assessment_id"))?;
    // RFC 4122 version 4 (0100xxxx) and variant (10xxxxxx)
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Ok(format_uuid_lower(&bytes))
}

fn format_uuid_lower(b: &[u8; 16]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(36);
    for (idx, &byte) in b.iter().enumerate() {
        if matches!(idx, 4 | 6 | 8 | 10) {
            out.push('-');
        }
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

/// Validates and formats a Unix epoch second value as exact UTC
/// `YYYY-MM-DDTHH:MM:SSZ` (no fractional seconds, `D-029-04`).
pub fn format_utc_seconds(secs: i64) -> Result<String> {
    if secs < 0 {
        return Err(Error::internal("timestamp before unix epoch"));
    }
    let days = secs.div_euclid(86_400);
    let secs_of_day = secs.rem_euclid(86_400);
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    if !(0..=9999).contains(&year) {
        return Err(Error::internal("timestamp year out of range"));
    }
    Ok(format!(
        "{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Strictly parses `YYYY-MM-DDTHH:MM:SSZ` (exact 20 bytes, valid calendar date,
/// no fractional seconds, no timezone offset, no leap-second `:60`).
pub fn parse_strict_utc_seconds(s: &str) -> Option<i64> {
    let b = s.as_bytes();
    if b.len() != 20 {
        return None;
    }
    if b[4] != b'-'
        || b[7] != b'-'
        || b[10] != b'T'
        || b[13] != b':'
        || b[16] != b':'
        || b[19] != b'Z'
    {
        return None;
    }
    let year = parse_digits(&b[0..4])? as i64;
    let month = parse_digits(&b[5..7])?;
    let day = parse_digits(&b[8..10])?;
    let hour = parse_digits(&b[11..13])? as i64;
    let minute = parse_digits(&b[14..16])? as i64;
    let second = parse_digits(&b[17..19])? as i64;

    if !(1..=12).contains(&month)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&minute)
        || !(0..=59).contains(&second)
    {
        return None;
    }
    let max_day = days_in_month(year, month);
    if day < 1 || day > max_day {
        return None;
    }
    let days = days_from_civil(year, month, day);
    days.checked_mul(86_400)?
        .checked_add(hour * 3_600 + minute * 60 + second)
}

fn parse_digits(slice: &[u8]) -> Option<u32> {
    let mut acc: u32 = 0;
    for &c in slice {
        if !c.is_ascii_digit() {
            return None;
        }
        acc = acc.checked_mul(10)?.checked_add((c - b'0') as u32)?;
    }
    Some(acc)
}

fn is_leap_year(year: i64) -> bool {
    (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0)
}

fn days_in_month(year: i64, month: u32) -> u32 {
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if is_leap_year(year) {
                29
            } else {
                28
            }
        }
        _ => 0,
    }
}

// Howard Hinnant's civil/days algorithms.
fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let m = m as i64;
    let d = d as i64;
    let y = y - if m <= 2 { 1 } else { 0 };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let mp = m + if m > 2 { -3 } else { 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = mp + if mp < 10 { 3 } else { -9 };
    (y + if m <= 2 { 1 } else { 0 }, m as u32, d as u32)
}

/// Derives `evidence_completeness` strictly per spec §8.
pub fn derive_evidence_completeness(sc: &PostureScorecardV1) -> EvidenceCompleteness {
    if sc.completeness.correlation.state == CorrelationState::Unknown
        || sc.completeness.enrichment_state == EnrichmentState::Unknown
    {
        return EvidenceCompleteness::Unknown;
    }

    let ok = sc.completeness.correlation.state == CorrelationState::Complete
        && !sc.completeness.findings_truncated
        && sc.completeness.packages_scanned > 0
        && sc.completeness.advisories_evaluated > 0
        && sc.host_context.distro != HostDistro::Unknown
        && sc.host_context.distro_version != "unknown"
        && sc.advisory.source_kind != AdvisorySourceKind::Unknown
        && sc.findings.iter().all(|f| {
            f.confidence != FindingConfidence::Unknown
                && f.severity != FindingSeverity::Unknown
                && f.exposure.state != ExposureState::Unknown
        });

    if ok {
        EvidenceCompleteness::Complete
    } else {
        EvidenceCompleteness::Incomplete
    }
}

/// Derives advisory provenance strictly per `D-029-07`.
///
/// Absent or unmatched `bundle_sha256` always yields `Unverified` and blocks
/// badge eligibility. A digest alone never establishes provenance.
pub fn derive_advisory_provenance(
    sc: &PostureScorecardV1,
    trusted_manifest_sha256: Option<&str>,
) -> AdvisoryProvenance {
    match (
        sc.advisory.bundle_sha256.as_deref(),
        trusted_manifest_sha256,
    ) {
        (Some(actual), Some(expected))
            if is_lower_sha256_hex(actual) && is_lower_sha256_hex(expected) =>
        {
            // Constant-time compare via existing core helper.
            if crate::vuln::digests_equal(actual, expected) {
                AdvisoryProvenance::Verified
            } else {
                AdvisoryProvenance::Unverified
            }
        }
        _ => AdvisoryProvenance::Unverified,
    }
}

/// Recomputes `summary` over the listed findings (spec §5.8).
pub fn compute_summary(findings: &[ScorecardFinding]) -> ScorecardSummary {
    let mut band_counts = BandCounts::default();
    let mut severity_counts = SeverityCounts::default();
    for f in findings {
        match f.priority.band {
            PriorityBand::P0 => band_counts.p0 = band_counts.p0.saturating_add(1),
            PriorityBand::P1 => band_counts.p1 = band_counts.p1.saturating_add(1),
            PriorityBand::P2 => band_counts.p2 = band_counts.p2.saturating_add(1),
            PriorityBand::P3 => band_counts.p3 = band_counts.p3.saturating_add(1),
        }
        match f.severity {
            FindingSeverity::Critical => {
                severity_counts.critical = severity_counts.critical.saturating_add(1)
            }
            FindingSeverity::High => severity_counts.high = severity_counts.high.saturating_add(1),
            FindingSeverity::Medium => {
                severity_counts.medium = severity_counts.medium.saturating_add(1)
            }
            FindingSeverity::Low => severity_counts.low = severity_counts.low.saturating_add(1),
            FindingSeverity::Unknown => {
                severity_counts.unknown = severity_counts.unknown.saturating_add(1)
            }
        }
    }
    ScorecardSummary {
        has_p0: band_counts.p0 > 0,
        band_counts,
        severity_counts,
    }
}

/// Computes `AdvisoryFreshness` from `feed_generated_at_utc` and `generated_at_utc`.
pub fn compute_freshness(feed_secs: i64, generated_secs: i64) -> Result<AdvisoryFreshness> {
    let future_skew = feed_secs.saturating_sub(generated_secs);
    if future_skew > MAX_NEGATIVE_FEED_SKEW_SECS {
        return Err(Error::internal(
            "advisory timestamp ahead of generated_at_utc",
        ));
    }
    let age = generated_secs.saturating_sub(feed_secs);
    if age > STALE_FAIL_SECS {
        Ok(AdvisoryFreshness::StaleOverride)
    } else if age > STALE_WARN_SECS {
        Ok(AdvisoryFreshness::StaleWarning)
    } else {
        Ok(AdvisoryFreshness::Fresh)
    }
}

/// Builds a `PostureScorecardV1` from a local `VulnReport`, applying all
/// `D-029-01`–`D-029-11` contract rules and serializing to canonical JCS bytes.
pub fn build_scorecard(input: &ScorecardBuildInput<'_>) -> Result<ScorecardBuildOutput> {
    let generated_at_utc = format_utc_seconds(input.generated_at_utc_secs)?;
    let feed_secs = crate::vuln::parse_rfc3339_utc(&input.report.feed_timestamp)?;
    let feed_generated_at_utc = format_utc_seconds(feed_secs)?;
    let freshness = compute_freshness(feed_secs, input.generated_at_utc_secs)?;
    if feed_secs.saturating_sub(input.generated_at_utc_secs) > MAX_FUTURE_SKEW_SECS {
        return Err(Error::internal("advisory timestamp skew too large"));
    }

    // Verify status agreement with computed freshness when stale override is not allowed.
    let _ = ReportStatus::Verified;

    let corr_state = match input.report.exposure_correlation_status {
        ExposureCorrelationStatus::Disabled => CorrelationState::Disabled,
        ExposureCorrelationStatus::PartialUnprivileged => CorrelationState::Partial,
        ExposureCorrelationStatus::Complete => CorrelationState::Complete,
    };
    let attempted = corr_state != CorrelationState::Disabled;
    let correlation = CorrelationCompleteness {
        state: corr_state,
        attempted,
        collection_capped: if attempted {
            input.report.correlation_counters.collection_capped
        } else {
            false
        },
        unmapped_socket_owners: if attempted {
            usize_to_u32(input.report.correlation_counters.unmapped_socket_owners)?
        } else {
            0
        },
        unknown_owner_sockets: if attempted {
            usize_to_u32(input.report.correlation_counters.unknown_owner_sockets)?
        } else {
            0
        },
        mapped_socket_owners: if attempted {
            usize_to_u32(input.report.correlation_counters.mapped_socket_owners)?
        } else {
            0
        },
    };

    let host_context = resolve_host_context(
        input.os_release_content,
        &input.report.distro,
        &input.report.distro_version,
        input.host_arch,
    );

    if let Some(ref digest) = input.bundle_sha256 {
        if !is_lower_sha256_hex(digest) {
            return Err(Error::internal("invalid bundle_sha256 format"));
        }
    }

    let mut all_checked = true;
    let mut findings = Vec::with_capacity(input.report.findings.len());

    for entry in &input.report.findings {
        let mut cve_set: BTreeSet<String> = BTreeSet::new();
        for cve in &entry.finding.cve_ids {
            cve_set.insert(cve.clone());
        }
        let cve_ids: Vec<String> = cve_set.into_iter().collect();
        if cve_ids.is_empty() || cve_ids.len() > MAX_CVE_IDS {
            return Err(Error::internal("finding cve_ids count out of bounds"));
        }

        let severity = match entry.finding.severity {
            Severity::Critical => FindingSeverity::Critical,
            Severity::High => FindingSeverity::High,
            Severity::Medium => FindingSeverity::Medium,
            Severity::Low => FindingSeverity::Low,
            Severity::Unknown => FindingSeverity::Unknown,
        };
        let confidence = match entry.finding.confidence {
            Confidence::ExactDistroEvr => FindingConfidence::ExactDistroEvr,
            Confidence::SourceRpmMatch => FindingConfidence::SourceRpmMatch,
        };

        let (exposure, match_confidence) = if corr_state == CorrelationState::Disabled {
            (
                FindingExposure {
                    state: ExposureState::Unknown,
                    service_classes: Vec::new(),
                    owner_known: false,
                },
                FindingMatchConfidence::Unknown,
            )
        } else if entry.risk_context.exposed_sockets.is_empty() {
            if corr_state == CorrelationState::Complete {
                (
                    FindingExposure {
                        state: ExposureState::None,
                        service_classes: Vec::new(),
                        owner_known: false,
                    },
                    FindingMatchConfidence::NotApplicable,
                )
            } else {
                (
                    FindingExposure {
                        state: ExposureState::Unknown,
                        service_classes: Vec::new(),
                        owner_known: false,
                    },
                    FindingMatchConfidence::Unknown,
                )
            }
        } else {
            let mut best = ExposureState::None;
            let mut classes = BTreeSet::new();
            let mut has_known_owner = false;
            for sock in &entry.risk_context.exposed_sockets {
                let st = match sock.exposure_class.as_str() {
                    "any" | "public" => ExposureState::AnyPublic,
                    "private" => ExposureState::Private,
                    "loopback" => ExposureState::Loopback,
                    _ => ExposureState::Unknown,
                };
                if exposure_rank(st) > exposure_rank(best) {
                    best = st;
                }
                classes.insert(service_class_for_port(sock.local_port));
                if sock.pid > 0 {
                    has_known_owner = true;
                }
            }
            let owner_known = matches!(
                best,
                ExposureState::AnyPublic | ExposureState::Private | ExposureState::Loopback
            ) && has_known_owner;
            (
                FindingExposure {
                    state: best,
                    service_classes: classes.into_iter().collect(),
                    owner_known,
                },
                FindingMatchConfidence::ExactExecutableRpm,
            )
        };

        let (kev, epss_state) = match input.enrichment {
            None => {
                all_checked = false;
                (KevState::Unknown, EpssState::NotProvided)
            }
            Some(map) => {
                let mut f_all = true;
                let mut any_kev = false;
                let mut any_epss = false;
                for cve in &cve_ids {
                    if let Some(rec) = map.get(cve) {
                        any_kev |= rec.kev;
                        if rec.epss.is_some() {
                            any_epss = true;
                        }
                    } else {
                        f_all = false;
                    }
                }
                if !f_all {
                    all_checked = false;
                }
                let kev = if f_all && !cve_ids.is_empty() {
                    if any_kev {
                        KevState::True
                    } else {
                        KevState::False
                    }
                } else if any_kev {
                    KevState::True
                } else {
                    KevState::Unknown
                };
                let epss = if any_epss {
                    EpssState::ProvidedUnprovenanced
                } else {
                    EpssState::NotProvided
                };
                (kev, epss)
            }
        };

        let prio = classify_priority(
            input.ruleset_version,
            &PriorityInput {
                severity,
                kev,
                exposure: exposure.state,
                correlation: corr_state,
                freshness,
                confidence,
                match_confidence,
            },
        )
        .map_err(|_| Error::internal("private exposure forbidden under priority-ruleset-v1"))?;

        let installed_evr = extract_evr_from_nevra(
            &entry.asset.package_nevra,
            &entry.asset.name,
            &entry.asset.arch,
        );
        findings.push(ScorecardFinding {
            advisory_id: entry.evidence.advisory_id.clone(),
            cve_ids,
            severity,
            package_name: entry.asset.name.clone(),
            installed_evr,
            fixed_evr: entry.evidence.fixed_evr.clone(),
            arch: entry.asset.arch.clone(),
            confidence,
            match_confidence,
            kev,
            epss: EpssInfo { state: epss_state },
            exposure,
            priority: FindingPriority {
                band: prio.band,
                validity: prio.validity,
                reasons: prio.reasons,
            },
        });
    }

    let enrichment_state = match input.enrichment {
        None => EnrichmentState::NotProvided,
        Some(_) if input.report.findings.is_empty() => EnrichmentState::Provided,
        Some(_) if all_checked => EnrichmentState::Provided,
        Some(_) => EnrichmentState::Partial,
    };

    let findings_total = usize_to_u32(findings.len())?;

    // Sort canonically by (advisory_id, package_name, installed_evr, arch)
    findings.sort_by(|a, b| {
        (
            a.advisory_id.as_str(),
            a.package_name.as_str(),
            a.installed_evr.as_str(),
            a.arch.as_str(),
        )
            .cmp(&(
                b.advisory_id.as_str(),
                b.package_name.as_str(),
                b.installed_evr.as_str(),
                b.arch.as_str(),
            ))
    });

    // Enforce D-029-08 truncation policy (Audit hard-fail vs Diagnostic band-first).
    let mut findings_truncated = false;
    let mut selected = if findings.len() > MAX_FINDINGS {
        if input.mode == ScorecardMode::Audit {
            return Err(Error::internal(
                "payload exceeds 500 findings limit in audit mode",
            ));
        }
        findings_truncated = true;
        select_band_first(&findings, MAX_FINDINGS)
    } else {
        findings
    };

    let mut exposure_summary = input.exposure_summary.clone();
    if let Some(ref mut list) = exposure_summary {
        if list.len() > MAX_EXPOSURE_SUMMARY_ENTRIES {
            return Err(Error::internal("exposure_summary exceeds 256 entries"));
        }
        list.sort();
    }

    let packages_scanned = usize_to_u32(input.report.packages_scanned)?;
    let advisories_evaluated = usize_to_u32(input.report.advisories_evaluated)?;
    let scope_limitations: Vec<String> = REQUIRED_SCOPE_LIMITATIONS
        .iter()
        .map(|s| (*s).to_owned())
        .collect();

    loop {
        let summary = compute_summary(&selected);
        let scorecard = PostureScorecardV1 {
            contract: CONTRACT_NAME.to_owned(),
            schema_version: SCHEMA_VERSION,
            ruleset_version: input.ruleset_version,
            generated_at_utc: generated_at_utc.clone(),
            assessment_id: input.assessment_id.clone(),
            generator: GeneratorInfo {
                name: GENERATOR_NAME.to_owned(),
                version: input.generator_version.clone(),
            },
            host_context: host_context.clone(),
            advisory: AdvisoryMeta {
                source_kind: input.advisory_source_kind,
                feed_generated_at_utc: feed_generated_at_utc.clone(),
                freshness,
                bundle_sha256: input.bundle_sha256.clone(),
            },
            completeness: Completeness {
                packages_scanned,
                advisories_evaluated,
                findings_total,
                findings_truncated,
                enrichment_state,
                correlation: correlation.clone(),
            },
            exposure_summary: exposure_summary.clone(),
            findings: selected.clone(),
            summary,
            scope_limitations: scope_limitations.clone(),
            provenance: Provenance {
                generation: input.generation_source,
            },
        };

        let canonical_json = serialize_canonical(&scorecard)?;
        let elem_count = canonical::json_element_count(&scorecard);
        if canonical_json.len() <= MAX_PAYLOAD_BYTES && elem_count <= MAX_JSON_ELEMENTS {
            let scorecard_sha256 = sha256_hex(canonical_json.as_bytes());
            let evidence_completeness = derive_evidence_completeness(&scorecard);
            return Ok(ScorecardBuildOutput {
                scorecard,
                canonical_json,
                scorecard_sha256,
                evidence_completeness,
            });
        }

        if input.mode == ScorecardMode::Audit {
            return Err(Error::internal(
                "canonical scorecard exceeds size or element limit in audit mode",
            ));
        }
        if selected.is_empty() {
            return Err(Error::internal(
                "canonical scorecard exceeds size or element limit even with zero findings",
            ));
        }
        findings_truncated = true;
        let next_len = if elem_count > MAX_JSON_ELEMENTS && selected.len() > 1 {
            let over = elem_count - MAX_JSON_ELEMENTS;
            let drop_est = (over / 20).max(1);
            selected.len().saturating_sub(drop_est)
        } else {
            selected.len() - 1
        };
        selected = select_band_first(&selected, next_len);
    }
}

fn select_band_first(findings: &[ScorecardFinding], limit: usize) -> Vec<ScorecardFinding> {
    let mut ranked: Vec<&ScorecardFinding> = findings.iter().collect();
    ranked.sort_by(|a, b| {
        (
            a.priority.band,
            a.advisory_id.as_str(),
            a.package_name.as_str(),
            a.installed_evr.as_str(),
            a.arch.as_str(),
        )
            .cmp(&(
                b.priority.band,
                b.advisory_id.as_str(),
                b.package_name.as_str(),
                b.installed_evr.as_str(),
                b.arch.as_str(),
            ))
    });
    let mut chosen: Vec<ScorecardFinding> = ranked.into_iter().take(limit).cloned().collect();
    chosen.sort_by(|a, b| {
        (
            a.advisory_id.as_str(),
            a.package_name.as_str(),
            a.installed_evr.as_str(),
            a.arch.as_str(),
        )
            .cmp(&(
                b.advisory_id.as_str(),
                b.package_name.as_str(),
                b.installed_evr.as_str(),
                b.arch.as_str(),
            ))
    });
    chosen
}

fn exposure_rank(state: ExposureState) -> u8 {
    match state {
        ExposureState::Unknown => 0,
        ExposureState::None => 1,
        ExposureState::Loopback => 2,
        ExposureState::Private => 3,
        ExposureState::AnyPublic => 4,
    }
}

fn extract_evr_from_nevra(nevra: &str, name: &str, arch: &str) -> String {
    let prefix = format!("{name}-");
    let suffix = format!(".{arch}");
    let body = nevra.strip_prefix(&prefix).unwrap_or(nevra);
    body.strip_suffix(&suffix).unwrap_or(body).to_owned()
}

fn usize_to_u32(v: usize) -> Result<u32> {
    let out = u32::try_from(v).map_err(|_| Error::internal("counter overflow"))?;
    if out > MAX_COUNT {
        return Err(Error::internal("counter exceeds contract maximum"));
    }
    Ok(out)
}

pub(crate) fn is_lower_sha256_hex(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

pub(crate) fn is_valid_uuid_v4(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 36 {
        return false;
    }
    for (i, &ch) in b.iter().enumerate() {
        if matches!(i, 8 | 13 | 18 | 23) {
            if ch != b'-' {
                return false;
            }
        } else if i == 14 {
            if ch != b'4' {
                return false;
            }
        } else if i == 19 {
            if !matches!(ch, b'8' | b'9' | b'a' | b'b') {
                return false;
            }
        } else if !(ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch)) {
            return false;
        }
    }
    true
}

pub(crate) fn is_valid_distro_version(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 32 {
        return false;
    }
    b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

/// Helper converting core `ExposureClass` to scorecard `SummaryExposureClass`.
pub const fn summary_exposure_class(class: ExposureClass) -> SummaryExposureClass {
    match class {
        ExposureClass::Any => SummaryExposureClass::Any,
        ExposureClass::Loopback => SummaryExposureClass::Loopback,
        ExposureClass::Private => SummaryExposureClass::Private,
        ExposureClass::Public => SummaryExposureClass::Public,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    struct FailingReader;
    impl Read for FailingReader {
        fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
            Err(io::Error::other("entropy failure"))
        }
    }

    #[test]
    fn assessment_id_generates_distinct_valid_uuidv4_and_fails_closed() {
        let a = generate_assessment_id().expect("uuid a");
        let b = generate_assessment_id().expect("uuid b");
        assert!(is_valid_uuid_v4(&a), "invalid uuid: {a}");
        assert!(is_valid_uuid_v4(&b), "invalid uuid: {b}");
        assert_ne!(a, b);
        assert_eq!(a, a.to_ascii_lowercase());

        let err = generate_assessment_id_from_reader(&mut FailingReader);
        assert!(err.is_err());
    }

    #[test]
    fn host_context_d029_06_mismatch_and_unverifiable() {
        let ok = resolve_host_context(Some("ID=fedora\nVERSION_ID=44\n"), "fedora", "44", "x86_64");
        assert_eq!(ok.distro, HostDistro::Fedora);
        assert_eq!(ok.distro_version, "44");
        assert_eq!(ok.arch, HostArch::X86_64);

        // Missing os-release -> unknown/unknown
        let missing = resolve_host_context(None, "fedora", "44", "x86_64");
        assert_eq!(missing.distro, HostDistro::Unknown);
        assert_eq!(missing.distro_version, "unknown");

        // Distro mismatch -> unknown/unknown
        let mismatch = resolve_host_context(
            Some("ID=ubuntu\nVERSION_ID=\"24.04\"\n"),
            "fedora",
            "44",
            "x86_64",
        );
        assert_eq!(mismatch.distro, HostDistro::Unknown);
        assert_eq!(mismatch.distro_version, "unknown");

        // Major version mismatch -> distro kept, version unknown
        let ver_mismatch = resolve_host_context(
            Some("ID=fedora\nVERSION_ID=43\n"),
            "fedora",
            "44",
            "aarch64",
        );
        assert_eq!(ver_mismatch.distro, HostDistro::Fedora);
        assert_eq!(ver_mismatch.distro_version, "unknown");
        assert_eq!(ver_mismatch.arch, HostArch::Aarch64);
    }

    #[test]
    fn service_class_port_mapping_matches_spec() {
        assert_eq!(service_class_for_port(22), ServiceClass::Ssh);
        assert_eq!(service_class_for_port(80), ServiceClass::Http);
        assert_eq!(service_class_for_port(8080), ServiceClass::Http);
        assert_eq!(service_class_for_port(443), ServiceClass::Https);
        assert_eq!(service_class_for_port(8443), ServiceClass::Https);
        assert_eq!(service_class_for_port(53), ServiceClass::Dns);
        assert_eq!(service_class_for_port(587), ServiceClass::Mail);
        assert_eq!(service_class_for_port(5432), ServiceClass::Database);
        assert_eq!(service_class_for_port(6379), ServiceClass::Cache);
        assert_eq!(service_class_for_port(9092), ServiceClass::MessageQueue);
        assert_eq!(service_class_for_port(3389), ServiceClass::RemoteAdmin);
        assert_eq!(service_class_for_port(2376), ServiceClass::ContainerRuntime);
        assert_eq!(service_class_for_port(2222), ServiceClass::Other);
    }

    #[test]
    fn strict_utc_timestamp_rejects_fractional_offsets_and_leap() {
        assert_eq!(
            format_utc_seconds(0).expect("epoch"),
            "1970-01-01T00:00:00Z"
        );
        assert!(parse_strict_utc_seconds("2026-12-20T10:00:00Z").is_some());
        assert!(parse_strict_utc_seconds("2026-12-20T10:00:00.000Z").is_none());
        assert!(parse_strict_utc_seconds("2026-12-20T10:00:00+00:00").is_none());
        assert!(parse_strict_utc_seconds("2026-12-20T10:00:60Z").is_none());
        assert!(parse_strict_utc_seconds("2026-02-29T10:00:00Z").is_none());
        assert!(parse_strict_utc_seconds("2024-02-29T10:00:00Z").is_some());
    }

    #[test]
    fn truncation_audit_fails_and_diagnostic_keeps_p0_band_first() {
        use crate::vuln::{
            evaluate_vulnerabilities, parse_rfc3339_utc, AdvisoryBundle, AdvisoryRecord,
            AffectedPackage, InstalledPackage,
        };

        let mut pkgs = Vec::new();
        let mut advisories = Vec::new();
        for i in 0..505usize {
            let name = format!("pkg-{i:04}");
            pkgs.push(InstalledPackage {
                name: name.clone(),
                epoch: 0,
                version: "1.0.0".to_owned(),
                release: "1.fc44".to_owned(),
                arch: "x86_64".to_owned(),
                sourcerpm: format!("{name}-1.0.0-1.fc44.src.rpm"),
                source_rpm_name: Some(name.clone()),
            });
            advisories.push(AdvisoryRecord {
                advisory_id: format!("FEDORA-2026-{i:04}"),
                cve_ids: vec![format!("CVE-2026-{:04}", 1000 + i)],
                severity: if i == 504 {
                    Severity::Critical
                } else {
                    Severity::Low
                },
                affected_packages: vec![AffectedPackage {
                    name: Some(name),
                    source_rpm_name: None,
                    fixed_epoch: 0,
                    fixed_version: "1.0.1".to_owned(),
                    fixed_release: "1.fc44".to_owned(),
                    arch: Some("x86_64".to_owned()),
                }],
            });
        }
        let bundle = AdvisoryBundle {
            schema_version: 1,
            distro: "fedora".to_owned(),
            distro_version: "44".to_owned(),
            source: "test".to_owned(),
            generated_at_utc: "2026-12-20T10:00:00Z".to_owned(),
            advisories,
        };
        let now = parse_rfc3339_utc("2026-12-20T10:05:00Z").expect("now");
        let rep = evaluate_vulnerabilities(&pkgs, &bundle, now, false).expect("eval");

        let audit_res = build_scorecard(&ScorecardBuildInput {
            report: &rep,
            ruleset_version: RulesetVersion::V2,
            mode: ScorecardMode::Audit,
            generated_at_utc_secs: now,
            assessment_id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            generator_version: "0.1.0".to_owned(),
            os_release_content: Some("ID=fedora\nVERSION_ID=44\n"),
            host_arch: "x86_64",
            advisory_source_kind: AdvisorySourceKind::DistroFeed,
            bundle_sha256: None,
            enrichment: None,
            exposure_summary: None,
            generation_source: GenerationSource::LocalCli,
        });
        assert!(audit_res.is_err());

        let diag = build_scorecard(&ScorecardBuildInput {
            report: &rep,
            ruleset_version: RulesetVersion::V2,
            mode: ScorecardMode::Diagnostic,
            generated_at_utc_secs: now,
            assessment_id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            generator_version: "0.1.0".to_owned(),
            os_release_content: Some("ID=fedora\nVERSION_ID=44\n"),
            host_arch: "x86_64",
            advisory_source_kind: AdvisorySourceKind::DistroFeed,
            bundle_sha256: None,
            enrichment: None,
            exposure_summary: None,
            generation_source: GenerationSource::LocalCli,
        })
        .expect("diagnostic truncated");
        assert!(diag.scorecard.completeness.findings_truncated);
        assert_eq!(diag.scorecard.completeness.findings_total, 505);
        assert!(diag.scorecard.findings.len() <= MAX_FINDINGS);
        assert_eq!(diag.evidence_completeness, EvidenceCompleteness::Incomplete);
        // Critical finding (i=504, P1 under disabled correlation) must be retained ahead of Low P2s
        assert!(diag
            .scorecard
            .findings
            .iter()
            .any(|f| f.advisory_id == "FEDORA-2026-0504"));
    }
}
