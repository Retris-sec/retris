//! Local remediation contracts and deterministic context enrichment (TASK-015).
//!
//! Pure types and deterministic scoring/enrichment only. No I/O, no
//! process execution, and no automatic firewall mutation.

pub mod context;
pub mod patch;
pub mod types;

pub use context::{enrich_detection, sanitise_summary};
pub use patch::{
    is_older_than_fixed, is_protected, parse_evr, satisfies_fixed, validate_evr,
    validate_package_name, PatchProposal, PatchTarget, MAX_PATCH_PACKAGES, MAX_RPM_IDENT_CHARS,
    MIN_FREE_BYTES, PROTECTED_PREFIXES,
};
pub use types::{
    DetectionInput, RemediationAction, RemediationContext, RemediationId, RemediationRecord,
    RemediationState, VerificationResult, MAX_BLAST_RADIUS_CHARS, MAX_SUMMARY_CHARS,
};
