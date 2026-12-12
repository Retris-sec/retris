//! Rollback engine for `TemporaryFirewallBlock` (TASK-015 AC5/AC6).

use std::path::Path;

use retris_core::{BlockRequest, Error, RemediationRecord, RemediationState, Result};

use crate::remediation::executor::remove_block_and_confirm;

/// Reverses an applied `TemporaryFirewallBlock` via `nft delete element` +
/// read-back confirmation, updating `rec` to `RolledBack` on success.
pub fn execute_rollback(
    nft_path: &Path,
    rec: &mut RemediationRecord,
    block: &BlockRequest,
    actor_uid: Option<u32>,
    reason: &str,
    now_secs: u64,
) -> Result<()> {
    if !matches!(
        rec.state,
        RemediationState::Approved | RemediationState::Executed | RemediationState::Verified
    ) {
        return Err(Error::usage("remediation cannot be rolled back"));
    }
    remove_block_and_confirm(nft_path, block)?;
    rec.state = RemediationState::RolledBack;
    if let Some(uid) = actor_uid {
        rec.actor_uid = Some(uid);
    }
    if !reason.is_empty() {
        rec.reason = reason.to_string();
    }
    rec.updated_at = now_secs;
    Ok(())
}
