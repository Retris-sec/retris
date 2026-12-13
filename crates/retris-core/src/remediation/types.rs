//! Shared remediation data types (TASK-015).

use std::net::Ipv4Addr;

use crate::error::{Error, Result};
use crate::firewall::{BlockProtocol, BlockRequest};

/// Maximum length (in Unicode scalar values) of stored summary/asset strings.
pub const MAX_SUMMARY_CHARS: usize = 256;
/// Maximum length (in Unicode scalar values) of blast-radius notes.
pub const MAX_BLAST_RADIUS_CHARS: usize = 160;

/// Monotonic remediation identifier (`> 0`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RemediationId(pub u64);

impl RemediationId {
    /// Validates and constructs a non-zero remediation identifier.
    pub fn new(raw: u64) -> Result<Self> {
        if raw == 0 {
            return Err(Error::usage("invalid remediation id"));
        }
        Ok(Self(raw))
    }

    pub fn get(self) -> u64 {
        self.0
    }
}

/// Lifecycle states of one remediation record (D-015-04).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum RemediationState {
    PendingApproval = 0,
    Approved = 1,
    Rejected = 2,
    Executed = 3,
    Verified = 4,
    RolledBack = 5,
    Failed = 6,
    /// `dnf5 history undo` failed; manual recovery required (TASK-020, SR-RECOVERY-1).
    RollbackFailed = 7,
}

impl RemediationState {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            0 => Some(Self::PendingApproval),
            1 => Some(Self::Approved),
            2 => Some(Self::Rejected),
            3 => Some(Self::Executed),
            4 => Some(Self::Verified),
            5 => Some(Self::RolledBack),
            6 => Some(Self::Failed),
            7 => Some(Self::RollbackFailed),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::PendingApproval => "pending_approval",
            Self::Approved => "approved",
            Self::Rejected => "rejected",
            Self::Executed => "executed",
            Self::Verified => "verified",
            Self::RolledBack => "rolled_back",
            Self::Failed => "failed",
            Self::RollbackFailed => "rollback_failed",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "pending_approval" => Some(Self::PendingApproval),
            "approved" => Some(Self::Approved),
            "rejected" => Some(Self::Rejected),
            "executed" => Some(Self::Executed),
            "verified" => Some(Self::Verified),
            "rolled_back" => Some(Self::RolledBack),
            "failed" => Some(Self::Failed),
            "rollback_failed" => Some(Self::RollbackFailed),
            _ => None,
        }
    }

    pub fn is_terminal(self) -> bool {
        matches!(
            self,
            Self::Rejected
                | Self::Verified
                | Self::RolledBack
                | Self::Failed
                | Self::RollbackFailed
        )
    }
}

/// Typed v1 remediation action: `TemporaryFirewallBlock` only (D-015-01).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemediationAction {
    TemporaryFirewallBlock(BlockRequest),
}

/// Validated M2 detection inputs feeding context enrichment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DetectionInput {
    /// TASK-005 batch SSH brute-force finding.
    SshBruteForce {
        source: Ipv4Addr,
        attempts: u64,
        port: u16,
    },
    /// TASK-013 live SSH auth failure event.
    SshAuthFailure {
        source: Ipv4Addr,
        port: u16,
        failures_in_window: u32,
    },
    /// TASK-009 policy alert with remote IPv4 target.
    PolicyAlert {
        rule_id: String,
        severity: String,
        remote_addr: Ipv4Addr,
        protocol: BlockProtocol,
        remote_port: u16,
    },
    /// TASK-010 connection delta spike from a remote IPv4 source.
    ConnectionDelta {
        remote_addr: Ipv4Addr,
        protocol: BlockProtocol,
        remote_port: u16,
        opened_count: u32,
    },
}

/// Enriched deterministic remediation context (AC1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationContext {
    pub id: RemediationId,
    pub risk_score: u8,
    pub affected_asset: String,
    pub attack_vector: String,
    pub action: RemediationAction,
    pub evidence: String,
    pub blast_radius: String,
}

/// Persisted remediation record in the Class A Remediation State Store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationRecord {
    pub context: RemediationContext,
    pub state: RemediationState,
    pub created_at: u64,
    pub updated_at: u64,
    pub actor_uid: Option<u32>,
    pub reason: String,
    pub applied_at: Option<u64>,
    pub verified_at: Option<u64>,
}

/// Outcome of post-execution verification (sync read-back or async observation).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationResult {
    pub id: RemediationId,
    pub passed: bool,
    pub stage: &'static str,
    pub detail: &'static str,
}
