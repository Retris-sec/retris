//! Offline distro-aware vulnerability reporting core (TASK-017).
//!
//! Pure, unprivileged, stateless vulnerability matching against
//! operator-supplied offline advisory bundles. Zero network egress and
//! zero persistent state.

pub mod advisory;
pub mod enrichment;
pub mod evr;
pub mod inventory;
pub mod report;
pub mod sha256;
pub mod sync;

pub use advisory::{
    parse_advisory_bundle, parse_rfc3339_utc, AdvisoryBundle, AdvisoryRecord, AffectedPackage,
    Severity, ADVISORY_SCHEMA_VERSION,
};
pub use enrichment::{
    parse_enrichment_bundle, EnrichmentRecord, ENRICHMENT_SCHEMA_VERSION, MAX_ENRICHMENT_BYTES,
    MAX_ENRICHMENT_RECORDS,
};
pub use evr::{compare_evr, rpmvercmp, Evr};
pub use inventory::{
    check_os_release_fedora, extract_source_rpm_name, parse_rpm_qa_output, InstalledPackage,
    PackageInventory, PROD_RPM_PATH, RPM_QUERY_FORMAT,
};
pub use report::{
    apply_enrichment, correlate_exposure, correlate_exposure_with_cap, evaluate_vulnerabilities,
    render_json, render_text, sanitise_text, Confidence, CorrelationCounters, ExposedSocketContext,
    ExposureCorrelationStatus, MatchConfidence, ReportStatus, SocketExeObservation, VulnAsset,
    VulnEvidence, VulnFindingDetail, VulnReport, VulnReportEntry, VulnRiskContext,
};
pub use sha256::{digests_equal, parse_sha256_file_content, parse_sha256_hex, sha256_hex};
pub use sync::{
    load_verified_cached_bundle, open_secure_file_readonly, render_sync_json, render_sync_text,
    validate_source_url, verify_and_promote_bundle, CacheMetadata, SyncOutcome, CURL_USER_AGENT,
    DEFAULT_SYNC_TIMEOUT_SECS, MAX_SHA256_FILE_BYTES, MAX_SYNC_TIMEOUT_SECS, PROD_CURL_PATH,
};

/// Maximum bytes read from `rpm -qa` stdout.
pub const MAX_RPM_STDOUT_BYTES: usize = 8 * 1024 * 1024;
/// Maximum number of installed packages accepted from `rpm -qa`.
pub const MAX_PACKAGES: usize = 20_000;
/// Maximum bytes read from an operator-supplied advisory bundle.
pub const MAX_ADVISORY_BUNDLE_BYTES: usize = 16 * 1024 * 1024;
/// Maximum advisory records accepted in one bundle.
pub const MAX_ADVISORY_RECORDS: usize = 50_000;
/// Maximum bytes per line for `rpm -qa` and `/etc/os-release` parsing.
pub const MAX_LINE_BYTES: usize = 65_536;
/// Feed age threshold (7 days) above which `staleness_warning` is true.
pub const STALE_WARN_SECS: i64 = 7 * 86_400;
/// Feed age threshold (30 days) above which the report fails closed unless `--allow-stale`.
pub const STALE_FAIL_SECS: i64 = 30 * 86_400;
/// Maximum allowed future clock skew for `generated_at_utc` (24 hours).
pub const MAX_FUTURE_SKEW_SECS: i64 = 86_400;
/// Maximum unique executable paths queried via `rpm -qf` per run (TASK-019).
pub const MAX_EXE_PATHS: usize = 512;
/// Maximum bytes read from `rpm -qf` stdout per invocation (TASK-019).
pub const MAX_RPM_QF_STDOUT_BYTES: usize = 2 * 1024 * 1024;
