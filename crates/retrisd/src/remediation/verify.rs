//! Two-stage non-blocking post-execution verification (TASK-015 D-015-05).
//!
//! Stage 1: synchronous `< 1 s` `nft` read-back inside `OP_REMED_APPROVE`
//! (before returning `ACK_OK`).
//! Stage 2: non-blocking asynchronous observation on the daemon scan loop
//! after `remediation_verify_window_secs` (default `30 s`).

use std::path::Path;

use retris_core::{BlockRequest, RemediationRecord, RemediationState, VerificationResult};

use crate::remediation::executor::is_block_present;

/// Stage 1: synchronous immediate `nft` read-back after apply.
pub fn verify_immediate(
    nft_path: &Path,
    rec: &RemediationRecord,
    block: &BlockRequest,
) -> VerificationResult {
    match is_block_present(nft_path, block) {
        Ok(true) => VerificationResult {
            id: rec.context.id,
            passed: true,
            stage: "sync_readback",
            detail: "nft element confirmed",
        },
        _ => VerificationResult {
            id: rec.context.id,
            passed: false,
            stage: "sync_readback",
            detail: "nft element missing after apply",
        },
    }
}

/// Stage 2: non-blocking background observation check on the daemon scan loop.
pub fn verify_observation(
    nft_path: &Path,
    rec: &RemediationRecord,
    block: &BlockRequest,
    now_secs: u64,
    window_secs: u64,
) -> Option<VerificationResult> {
    if rec.state != RemediationState::Executed {
        return None;
    }
    let applied_at = rec.applied_at.unwrap_or(rec.updated_at);
    if now_secs.saturating_sub(applied_at) < window_secs {
        return None;
    }
    let passed = matches!(is_block_present(nft_path, block), Ok(true));
    Some(VerificationResult {
        id: rec.context.id,
        passed,
        stage: "async_observation",
        detail: if passed {
            "mitigation active after observation window"
        } else {
            "nft element disappeared before observation window elapsed"
        },
    })
}
