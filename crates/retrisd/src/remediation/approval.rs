//! Operator-explicit approval gateway (TASK-015 D-015-05).
//!
//! 100% operator-explicit approval (deny-by-default). No automatic
//! execution path exists in v1.

use retris_core::{Error, RemediationRecord, RemediationState, Result};

/// Validates transition `PendingApproval -> Rejected`.
pub fn mark_rejected(
    rec: &mut RemediationRecord,
    actor_uid: u32,
    reason: &str,
    now_secs: u64,
) -> Result<()> {
    if rec.state != RemediationState::PendingApproval {
        return Err(Error::usage("remediation not pending"));
    }
    rec.state = RemediationState::Rejected;
    rec.actor_uid = Some(actor_uid);
    rec.reason = reason.to_string();
    rec.updated_at = now_secs;
    Ok(())
}

/// Validates transition `PendingApproval -> Approved` before execution.
pub fn mark_approved(
    rec: &mut RemediationRecord,
    actor_uid: u32,
    reason: &str,
    now_secs: u64,
) -> Result<()> {
    if rec.state != RemediationState::PendingApproval {
        return Err(Error::usage("remediation not pending"));
    }
    rec.state = RemediationState::Approved;
    rec.actor_uid = Some(actor_uid);
    rec.reason = reason.to_string();
    rec.updated_at = now_secs;
    Ok(())
}
