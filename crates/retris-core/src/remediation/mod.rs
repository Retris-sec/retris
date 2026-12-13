//! Local remediation contracts and deterministic context enrichment (TASK-015).
//!
//! Pure types and deterministic scoring/enrichment only. No I/O, no
//! process execution, and no automatic firewall mutation.

pub mod context;
pub mod types;

pub use context::{enrich_detection, sanitise_summary};
pub use types::{
    DetectionInput, RemediationAction, RemediationContext, RemediationId, RemediationRecord,
    RemediationState, VerificationResult, MAX_BLAST_RADIUS_CHARS, MAX_SUMMARY_CHARS,
};
