//! Remediation workflow coordinator (`retrisd`, TASK-015).

pub mod approval;
pub mod executor;
pub mod patch;
pub mod rollback;
pub mod store;
pub mod verify;

use std::path::Path;

use retris_core::{
    enrich_detection, sanitise_summary, BlockRequest, DaemonConfig, DetectionInput,
    RemediationAction, RemediationId, RemediationOp, RemediationRecord, RemediationRequest,
    RemediationResponse, RemediationState, RemediationWireItem, ACK_DENIED, ACK_FAILED,
    ACK_INVALID, ACK_OK, MAX_REMED_LIST_LIMIT,
};

use approval::{mark_approved, mark_rejected};
use executor::{
    apply_block, build_lockout_context, has_net_admin, is_triple_present, precheck_block,
    remove_block_and_confirm, resolve_nft_path,
};
use rollback::execute_rollback;
use store::{RemediationStore, StoreData, StoreLoad};
use verify::{verify_immediate, verify_observation};

/// Fail-closed audit sink for remediation lifecycle JSONL events (D-015-03).
pub trait RemediationAuditSink {
    fn emit_remediation(
        &mut self,
        event_type: &str,
        actor_uid: Option<u32>,
        remediation_id: u64,
        block: Option<&BlockRequest>,
        summary: &str,
    ) -> retris_core::Result<()>;
}

/// Owns remediation lifecycle state, approval gating, execution, verification,
/// and rollback for `retrisd`.
pub struct RemediationCoordinator {
    config: DaemonConfig,
    store: RemediationStore,
    data: StoreData,
    corrupt_on_load: bool,
    patch: patch::PatchCoordinator,
}

impl RemediationCoordinator {
    /// Opens or initializes the Remediation State Store.
    pub fn open(config: DaemonConfig, now_secs: u64) -> Self {
        let store_path = config
            .remediation_state_path
            .clone()
            .unwrap_or_else(|| "/var/lib/retris/remediation.state".to_string());
        let store = RemediationStore::new(store_path);
        let (mut data, corrupt_on_load) = match store.load(now_secs) {
            StoreLoad::Loaded(d) => (d, false),
            StoreLoad::Missing => (StoreData::default(), false),
            StoreLoad::CorruptQuarantined => (StoreData::default(), true),
        };
        RemediationStore::prune(&mut data, now_secs);
        let patch = patch::PatchCoordinator::open(config.clone(), now_secs);
        Self {
            config,
            store,
            data,
            corrupt_on_load: corrupt_on_load || patch.was_corrupt_on_load(),
            patch,
        }
    }

    /// `PackagePatch` records (TASK-020).
    pub fn patch_records(&self) -> &[patch::PatchRecord] {
        self.patch.records()
    }

    /// Handles `OP_REMED_PROPOSE_PATCH = 9` (creates `pending_approval` only).
    pub fn handle_propose_patch(
        &mut self,
        actor_uid: u32,
        req: &retris_core::ProposePatchRequest,
        now_secs: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> RemediationResponse {
        self.patch.handle_propose(actor_uid, req, now_secs, audit)
    }

    /// Typed T4 remote `temporary_firewall_block` execution (TASK-040).
    /// Enforces `firewall_control_enabled && remediation_enabled`, `CAP_NET_ADMIN`,
    /// `/proc/net` lockout guard, exact `duration_secs` (`60..=86400`), immediate read-back
    /// verify, and auto-rollback on verification failure.
    pub fn execute_remote_firewall_block(
        &mut self,
        block: BlockRequest,
        reason: &str,
        root: &Path,
        now_secs: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> retris_core::cloud::RemoteExecOutcome {
        use retris_core::cloud::{
            RemoteExecOutcome, RemoteOpStatus, MAX_REMOTE_BLOCK_DURATION_SECS,
            MIN_REMOTE_BLOCK_DURATION_SECS,
        };
        if !self.config.firewall_control_enabled || !self.config.remediation_enabled {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RejectedByAgent,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "firewall control or remediation disabled".to_string(),
            };
        }
        if block.duration_secs < u64::from(MIN_REMOTE_BLOCK_DURATION_SECS)
            || block.duration_secs > u64::from(MAX_REMOTE_BLOCK_DURATION_SECS)
        {
            return RemoteExecOutcome {
                status: RemoteOpStatus::PrecheckFailed,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "block duration out of range".to_string(),
            };
        }
        if precheck_block(&self.config, root, &block).is_err() {
            return RemoteExecOutcome {
                status: RemoteOpStatus::PrecheckFailed,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "firewall precheck failed".to_string(),
            };
        }
        let Ok(id) = RemediationId::new(self.data.next_id) else {
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "invalid remediation id".to_string(),
            };
        };
        if audit
            .emit_remediation("remediation_approved", None, id.get(), Some(&block), reason)
            .is_err()
        {
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "audit write failed before nft apply".to_string(),
            };
        }
        let ctx = retris_core::RemediationContext {
            id,
            risk_score: 0,
            affected_asset: sanitise_summary(
                &format!("{}:{}", block.protocol.name(), block.port),
                256,
            ),
            attack_vector: "remote_approved_block".to_string(),
            action: RemediationAction::TemporaryFirewallBlock(block),
            evidence: sanitise_summary(reason, 256),
            blast_radius: "single_tuple_temporary_block".to_string(),
        };
        self.data.next_id = self.data.next_id.saturating_add(1);
        let idx = self.data.records.len();
        self.data.records.push(RemediationRecord {
            context: ctx,
            state: RemediationState::Approved,
            created_at: now_secs,
            updated_at: now_secs,
            actor_uid: None,
            reason: sanitise_summary(reason, 256),
            applied_at: None,
            verified_at: None,
        });

        let nft_path = resolve_nft_path(&self.config);
        if apply_block(&nft_path, &block).is_err() {
            self.data.records[idx].state = RemediationState::Failed;
            self.data.records[idx].updated_at = now_secs;
            RemediationStore::prune(&mut self.data, now_secs);
            let _ = self.store.save(&self.data);
            let _ = audit.emit_remediation(
                "remediation_failed",
                None,
                id.get(),
                Some(&block),
                "nft apply failed",
            );
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: Some(id.get()),
                rollback_triggered: false,
                reboot_required: false,
                summary: "nft apply failed".to_string(),
            };
        }

        let ver = verify_immediate(&nft_path, &self.data.records[idx], &block);
        if !ver.passed {
            let _ = audit.emit_remediation(
                "remediation_rollback_initiated",
                None,
                id.get(),
                Some(&block),
                ver.detail,
            );
            if execute_rollback(
                &nft_path,
                &mut self.data.records[idx],
                &block,
                None,
                "auto rollback on remote sync verification failure",
                now_secs,
            )
            .is_ok()
            {
                let _ = audit.emit_remediation(
                    "remediation_rollback_completed",
                    None,
                    id.get(),
                    Some(&block),
                    "sync verification rollback completed",
                );
                RemediationStore::prune(&mut self.data, now_secs);
                let _ = self.store.save(&self.data);
                return RemoteExecOutcome {
                    status: RemoteOpStatus::RolledBack,
                    local_remediation_id: Some(id.get()),
                    rollback_triggered: true,
                    reboot_required: false,
                    summary: "immediate verification failed; rolled back".to_string(),
                };
            }
            self.data.records[idx].state = RemediationState::Failed;
            self.data.records[idx].updated_at = now_secs;
            RemediationStore::prune(&mut self.data, now_secs);
            let _ = self.store.save(&self.data);
            return RemoteExecOutcome {
                status: RemoteOpStatus::RollbackFailed,
                local_remediation_id: Some(id.get()),
                rollback_triggered: true,
                reboot_required: false,
                summary: "immediate verification and auto-rollback failed".to_string(),
            };
        }

        self.data.records[idx].state = RemediationState::Executed;
        self.data.records[idx].applied_at = Some(now_secs);
        self.data.records[idx].updated_at = now_secs;
        RemediationStore::prune(&mut self.data, now_secs);
        let save_idx = self.data.records.iter().position(|r| r.context.id == id);
        if audit
            .emit_remediation(
                "remediation_executed",
                None,
                id.get(),
                Some(&block),
                "remote nft block applied and confirmed",
            )
            .is_err()
            || self.store.save(&self.data).is_err()
        {
            let rb_ok = if let Some(j) = save_idx {
                execute_rollback(
                    &nft_path,
                    &mut self.data.records[j],
                    &block,
                    None,
                    "rollback due to audit/store failure",
                    now_secs,
                )
                .is_ok()
            } else {
                remove_block_and_confirm(&nft_path, &block).is_ok()
            };
            if rb_ok {
                RemediationStore::prune(&mut self.data, now_secs);
                let _ = self.store.save(&self.data);
                return RemoteExecOutcome {
                    status: RemoteOpStatus::Failed,
                    local_remediation_id: Some(id.get()),
                    rollback_triggered: true,
                    reboot_required: false,
                    summary: "audit or state store save failed; rolled back".to_string(),
                };
            }
            if let Some(j) = save_idx {
                self.data.records[j].state = RemediationState::Failed;
                self.data.records[j].updated_at = now_secs;
            }
            let _ = audit.emit_remediation(
                "remediation_rollback_failed",
                None,
                id.get(),
                Some(&block),
                "audit or state store save failed and auto-rollback failed",
            );
            RemediationStore::prune(&mut self.data, now_secs);
            let _ = self.store.save(&self.data);
            return RemoteExecOutcome {
                status: RemoteOpStatus::RollbackFailed,
                local_remediation_id: Some(id.get()),
                rollback_triggered: true,
                reboot_required: false,
                summary:
                    "audit or state store save failed; auto-rollback failed; manual check required"
                        .to_string(),
            };
        }

        RemoteExecOutcome {
            status: RemoteOpStatus::Verified,
            local_remediation_id: Some(id.get()),
            rollback_triggered: false,
            reboot_required: false,
            summary: "firewall block applied and verified".to_string(),
        }
    }

    /// Typed T4 remote `firewall_unblock` execution (TASK-040).
    /// Checks `firewall_control_enabled && remediation_enabled`, `CAP_NET_ADMIN`, `nft` binary,
    /// verifies element presence first (`precheck_failed` if absent), removes & confirms read-back,
    /// and reconciles any matching active `remediation.state` record to `RolledBack`.
    pub fn execute_remote_firewall_unblock(
        &mut self,
        block: BlockRequest,
        reason: &str,
        root: &Path,
        now_secs: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> retris_core::cloud::RemoteExecOutcome {
        use retris_core::cloud::{RemoteExecOutcome, RemoteOpStatus};
        if !self.config.firewall_control_enabled || !self.config.remediation_enabled {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RejectedByAgent,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "firewall control or remediation disabled".to_string(),
            };
        }
        if !has_net_admin(root) {
            return RemoteExecOutcome {
                status: RemoteOpStatus::PrecheckFailed,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "missing CAP_NET_ADMIN".to_string(),
            };
        }
        let nft_path = resolve_nft_path(&self.config);
        if !nft_path.is_file() {
            return RemoteExecOutcome {
                status: RemoteOpStatus::PrecheckFailed,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "nft binary unavailable".to_string(),
            };
        }
        match is_triple_present(&nft_path, &block) {
            Ok(true) => {}
            Ok(false) => {
                return RemoteExecOutcome {
                    status: RemoteOpStatus::PrecheckFailed,
                    local_remediation_id: None,
                    rollback_triggered: false,
                    reboot_required: false,
                    summary: "firewall element not present".to_string(),
                };
            }
            Err(_) => {
                return RemoteExecOutcome {
                    status: RemoteOpStatus::PrecheckFailed,
                    local_remediation_id: None,
                    rollback_triggered: false,
                    reboot_required: false,
                    summary: "nft list set failed".to_string(),
                };
            }
        }
        if remove_block_and_confirm(&nft_path, &block).is_err() {
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "nft delete or read-back verify failed".to_string(),
            };
        }

        // Reconcile matching active records so tick_async_verify does not emit stale rollback logs.
        let mut matched_id: Option<u64> = None;
        let mut changed = false;
        for rec in &mut self.data.records {
            if !rec.state.is_terminal() {
                let RemediationAction::TemporaryFirewallBlock(b) = rec.context.action;
                if b.source == block.source && b.protocol == block.protocol && b.port == block.port
                {
                    rec.state = RemediationState::RolledBack;
                    rec.updated_at = now_secs;
                    rec.reason = sanitise_summary(reason, 256);
                    if matched_id.is_none() {
                        matched_id = Some(rec.context.id.get());
                    }
                    changed = true;
                }
            }
        }
        if changed {
            let _ = self.store.save(&self.data);
        }
        let _ = audit.emit_remediation(
            "remediation_rollback_completed",
            None,
            matched_id.unwrap_or(0),
            Some(&block),
            reason,
        );
        RemoteExecOutcome {
            status: RemoteOpStatus::Verified,
            local_remediation_id: matched_id,
            rollback_triggered: false,
            reboot_required: false,
            summary: "firewall element removed and confirmed".to_string(),
        }
    }

    /// Typed T4 remote `package_patch` delegation (TASK-040).
    pub fn execute_remote_package_patch(
        &mut self,
        proposal: retris_core::PatchProposal,
        reason: &str,
        now_secs: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> retris_core::cloud::RemoteExecOutcome {
        self.patch
            .execute_remote_patch(proposal, reason, now_secs, audit)
    }

    /// Typed T4 remote `package_patch_rollback` delegation (TASK-040).
    pub fn execute_remote_patch_rollback(
        &mut self,
        local_remediation_id: u64,
        expected_targets_sha256: &str,
        reason: &str,
        now_secs: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> retris_core::cloud::RemoteExecOutcome {
        self.patch.execute_remote_patch_rollback(
            local_remediation_id,
            expected_targets_sha256,
            reason,
            now_secs,
            audit,
        )
    }

    pub fn was_corrupt_on_load(&self) -> bool {
        self.corrupt_on_load
    }

    pub fn records(&self) -> &[RemediationRecord] {
        &self.data.records
    }

    /// Creates a `pending_approval` remediation proposal from a detection event.
    /// Never executes a firewall change.
    pub fn propose_from_detection(
        &mut self,
        input: &DetectionInput,
        repeat_count: u32,
        root: &Path,
        now_secs: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> retris_core::Result<RemediationId> {
        let id = RemediationId::new(self.data.next_id)?;
        let lockout = build_lockout_context(root);
        let ctx = enrich_detection(id, input, repeat_count, &lockout)?;
        let RemediationAction::TemporaryFirewallBlock(block) = ctx.action;

        // Deduplicate against active non-terminal records for the same tuple.
        if let Some(existing) = self.data.records.iter().find(|r| {
            !r.state.is_terminal() && {
                let RemediationAction::TemporaryFirewallBlock(b) = r.context.action;
                b.source == block.source && b.protocol == block.protocol && b.port == block.port
            }
        }) {
            return Ok(existing.context.id);
        }

        // Fail-closed: audit before persisting proposal.
        audit.emit_remediation(
            "remediation_proposed",
            None,
            id.get(),
            Some(&block),
            &ctx.attack_vector,
        )?;

        self.data.next_id = self.data.next_id.saturating_add(1);
        self.data.records.push(RemediationRecord {
            context: ctx,
            state: RemediationState::PendingApproval,
            created_at: now_secs,
            updated_at: now_secs,
            actor_uid: None,
            reason: String::new(),
            applied_at: None,
            verified_at: None,
        });
        RemediationStore::prune(&mut self.data, now_secs);
        if self.store.save(&self.data).is_err() {
            let _ = self.data.records.pop();
            let _ = audit.emit_remediation(
                "remediation_failed",
                None,
                id.get(),
                Some(&block),
                "state store write failed",
            );
            return Err(retris_core::Error::internal("state store write failed"));
        }
        Ok(id)
    }

    /// Handles one authenticated NXRA v1 remediation IPC request (`3..=8`).
    pub fn handle_ipc(
        &mut self,
        actor_uid: u32,
        root: &Path,
        req: &RemediationRequest,
        now_secs: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> RemediationResponse {
        if req.kind == retris_core::ActionKind::PackagePatch {
            return self.patch.handle_ipc(actor_uid, req, now_secs, audit);
        }
        match &req.op {
            RemediationOp::List {
                state_filter,
                limit,
                offset,
            } => self.handle_list(req.request_id, *state_filter, *limit, *offset),
            RemediationOp::Show { remediation_id } => {
                self.handle_show(req.request_id, *remediation_id)
            }
            RemediationOp::DryRun { remediation_id } => {
                self.handle_dry_run(req.request_id, root, *remediation_id)
            }
            RemediationOp::Reject {
                remediation_id,
                reason,
            } => self.handle_reject(
                req.request_id,
                actor_uid,
                *remediation_id,
                reason,
                now_secs,
                audit,
            ),
            RemediationOp::Approve {
                remediation_id,
                reason,
            } => self.handle_approve(
                req.request_id,
                actor_uid,
                root,
                *remediation_id,
                reason,
                now_secs,
                audit,
            ),
            RemediationOp::Rollback {
                remediation_id,
                reason,
            } => self.handle_rollback(
                req.request_id,
                actor_uid,
                *remediation_id,
                reason,
                now_secs,
                audit,
            ),
        }
    }

    /// Non-blocking Stage 2 observation check invoked from the daemon scan loop.
    pub fn tick_async_verify(&mut self, now_secs: u64, audit: &mut dyn RemediationAuditSink) {
        if !self.config.remediation_enabled {
            return;
        }
        let nft_path = resolve_nft_path(&self.config);
        let window = self.config.remediation_verify_window_secs;
        let mut changed = false;

        for rec in &mut self.data.records {
            let RemediationAction::TemporaryFirewallBlock(block) = rec.context.action;
            let Some(res) = verify_observation(&nft_path, rec, &block, now_secs, window) else {
                continue;
            };
            if res.passed {
                if audit
                    .emit_remediation(
                        "remediation_verified",
                        rec.actor_uid,
                        rec.context.id.get(),
                        Some(&block),
                        res.detail,
                    )
                    .is_ok()
                {
                    rec.state = RemediationState::Verified;
                    rec.verified_at = Some(now_secs);
                    rec.updated_at = now_secs;
                    changed = true;
                }
            } else {
                let _ = audit.emit_remediation(
                    "remediation_rollback_initiated",
                    rec.actor_uid,
                    rec.context.id.get(),
                    Some(&block),
                    res.detail,
                );
                if execute_rollback(
                    &nft_path,
                    rec,
                    &block,
                    None,
                    "auto rollback on async verification failure",
                    now_secs,
                )
                .is_ok()
                {
                    let _ = audit.emit_remediation(
                        "remediation_rollback_completed",
                        rec.actor_uid,
                        rec.context.id.get(),
                        Some(&block),
                        "async verification rollback completed",
                    );
                    changed = true;
                } else {
                    rec.state = RemediationState::Failed;
                    rec.updated_at = now_secs;
                    let _ = audit.emit_remediation(
                        "remediation_failed",
                        rec.actor_uid,
                        rec.context.id.get(),
                        Some(&block),
                        "async verification rollback failed",
                    );
                    changed = true;
                }
            }
        }

        if changed {
            RemediationStore::prune(&mut self.data, now_secs);
            let _ = self.store.save(&self.data);
        }
    }

    fn handle_list(
        &self,
        request_id: u64,
        state_filter: u8,
        limit: u16,
        offset: u32,
    ) -> RemediationResponse {
        let cap = usize::from(limit.min(MAX_REMED_LIST_LIMIT));
        let items: Vec<RemediationWireItem> = self
            .data
            .records
            .iter()
            .filter(|r| state_filter == 0xFF || (r.state as u8) == state_filter)
            .skip(offset as usize)
            .take(cap)
            .map(to_wire_item)
            .collect();
        RemediationResponse {
            request_id,
            ack: ACK_OK,
            items,
        }
    }

    fn handle_show(&self, request_id: u64, remediation_id: u64) -> RemediationResponse {
        match self
            .data
            .records
            .iter()
            .find(|r| r.context.id.get() == remediation_id)
        {
            Some(rec) => RemediationResponse {
                request_id,
                ack: ACK_OK,
                items: vec![to_wire_item(rec)],
            },
            None => RemediationResponse {
                request_id,
                ack: ACK_INVALID,
                items: Vec::new(),
            },
        }
    }

    fn handle_dry_run(
        &self,
        request_id: u64,
        root: &Path,
        remediation_id: u64,
    ) -> RemediationResponse {
        let Some(rec) = self
            .data
            .records
            .iter()
            .find(|r| r.context.id.get() == remediation_id)
        else {
            return RemediationResponse {
                request_id,
                ack: ACK_INVALID,
                items: Vec::new(),
            };
        };
        let RemediationAction::TemporaryFirewallBlock(block) = rec.context.action;
        let ack = match precheck_block(&self.config, root, &block) {
            Ok(()) => ACK_OK,
            Err(_) => ACK_DENIED,
        };
        RemediationResponse {
            request_id,
            ack,
            items: vec![to_wire_item(rec)],
        }
    }

    fn handle_reject(
        &mut self,
        request_id: u64,
        actor_uid: u32,
        remediation_id: u64,
        reason: &str,
        now_secs: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> RemediationResponse {
        if !self.config.remediation_enabled {
            let _ = audit.emit_remediation(
                "remediation_failed",
                Some(actor_uid),
                remediation_id,
                None,
                "remediation disabled",
            );
            return RemediationResponse {
                request_id,
                ack: ACK_DENIED,
                items: Vec::new(),
            };
        }
        let Some(idx) = self
            .data
            .records
            .iter()
            .position(|r| r.context.id.get() == remediation_id)
        else {
            return RemediationResponse {
                request_id,
                ack: ACK_INVALID,
                items: Vec::new(),
            };
        };
        let prev = self.data.records[idx].clone();
        let RemediationAction::TemporaryFirewallBlock(block) = prev.context.action;
        if mark_rejected(&mut self.data.records[idx], actor_uid, reason, now_secs).is_err() {
            return RemediationResponse {
                request_id,
                ack: ACK_INVALID,
                items: Vec::new(),
            };
        }
        if audit
            .emit_remediation(
                "remediation_rejected",
                Some(actor_uid),
                remediation_id,
                Some(&block),
                reason,
            )
            .is_err()
            || self.store.save(&self.data).is_err()
        {
            self.data.records[idx] = prev;
            return RemediationResponse {
                request_id,
                ack: ACK_FAILED,
                items: Vec::new(),
            };
        }
        RemediationResponse {
            request_id,
            ack: ACK_OK,
            items: vec![to_wire_item(&self.data.records[idx])],
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn handle_approve(
        &mut self,
        request_id: u64,
        actor_uid: u32,
        root: &Path,
        remediation_id: u64,
        reason: &str,
        now_secs: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> RemediationResponse {
        if !self.config.remediation_enabled {
            let _ = audit.emit_remediation(
                "remediation_failed",
                Some(actor_uid),
                remediation_id,
                None,
                "remediation disabled",
            );
            return RemediationResponse {
                request_id,
                ack: ACK_DENIED,
                items: Vec::new(),
            };
        }
        let Some(idx) = self
            .data
            .records
            .iter()
            .position(|r| r.context.id.get() == remediation_id)
        else {
            return RemediationResponse {
                request_id,
                ack: ACK_INVALID,
                items: Vec::new(),
            };
        };
        let prev = self.data.records[idx].clone();
        let RemediationAction::TemporaryFirewallBlock(block) = prev.context.action;

        if mark_approved(&mut self.data.records[idx], actor_uid, reason, now_secs).is_err() {
            return RemediationResponse {
                request_id,
                ack: ACK_INVALID,
                items: Vec::new(),
            };
        }
        if precheck_block(&self.config, root, &block).is_err() {
            self.data.records[idx] = prev;
            let _ = audit.emit_remediation(
                "remediation_failed",
                Some(actor_uid),
                remediation_id,
                Some(&block),
                "precheck failed",
            );
            return RemediationResponse {
                request_id,
                ack: ACK_FAILED,
                items: Vec::new(),
            };
        }
        // Fail-closed intent audit before nft mutation.
        if audit
            .emit_remediation(
                "remediation_approved",
                Some(actor_uid),
                remediation_id,
                Some(&block),
                reason,
            )
            .is_err()
        {
            self.data.records[idx] = prev;
            return RemediationResponse {
                request_id,
                ack: ACK_FAILED,
                items: Vec::new(),
            };
        }

        let nft_path = resolve_nft_path(&self.config);
        if apply_block(&nft_path, &block).is_err() {
            self.data.records[idx] = prev;
            let _ = audit.emit_remediation(
                "remediation_failed",
                Some(actor_uid),
                remediation_id,
                Some(&block),
                "nft apply failed",
            );
            return RemediationResponse {
                request_id,
                ack: ACK_FAILED,
                items: Vec::new(),
            };
        }

        // Stage 1: synchronous immediate read-back verify (< 1 s).
        let ver = verify_immediate(&nft_path, &self.data.records[idx], &block);
        if !ver.passed {
            let _ = audit.emit_remediation(
                "remediation_rollback_initiated",
                Some(actor_uid),
                remediation_id,
                Some(&block),
                ver.detail,
            );
            if execute_rollback(
                &nft_path,
                &mut self.data.records[idx],
                &block,
                Some(actor_uid),
                "auto rollback on sync verification failure",
                now_secs,
            )
            .is_ok()
            {
                let _ = audit.emit_remediation(
                    "remediation_rollback_completed",
                    Some(actor_uid),
                    remediation_id,
                    Some(&block),
                    "sync verification rollback completed",
                );
                let _ = self.store.save(&self.data);
            } else {
                self.data.records[idx].state = RemediationState::Failed;
                self.data.records[idx].updated_at = now_secs;
                let _ = self.store.save(&self.data);
            }
            return RemediationResponse {
                request_id,
                ack: ACK_FAILED,
                items: Vec::new(),
            };
        }

        self.data.records[idx].state = RemediationState::Executed;
        self.data.records[idx].applied_at = Some(now_secs);
        self.data.records[idx].updated_at = now_secs;
        if audit
            .emit_remediation(
                "remediation_executed",
                Some(actor_uid),
                remediation_id,
                Some(&block),
                "nft block applied and confirmed",
            )
            .is_err()
            || self.store.save(&self.data).is_err()
        {
            // Fail-closed: roll back nft if outcome audit or store save fails.
            let _ = execute_rollback(
                &nft_path,
                &mut self.data.records[idx],
                &block,
                Some(actor_uid),
                "rollback due to audit/store failure",
                now_secs,
            );
            self.data.records[idx] = prev;
            return RemediationResponse {
                request_id,
                ack: ACK_FAILED,
                items: Vec::new(),
            };
        }

        RemediationResponse {
            request_id,
            ack: ACK_OK,
            items: vec![to_wire_item(&self.data.records[idx])],
        }
    }

    fn handle_rollback(
        &mut self,
        request_id: u64,
        actor_uid: u32,
        remediation_id: u64,
        reason: &str,
        now_secs: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> RemediationResponse {
        if !self.config.remediation_enabled {
            return RemediationResponse {
                request_id,
                ack: ACK_DENIED,
                items: Vec::new(),
            };
        }
        let Some(idx) = self
            .data
            .records
            .iter()
            .position(|r| r.context.id.get() == remediation_id)
        else {
            return RemediationResponse {
                request_id,
                ack: ACK_INVALID,
                items: Vec::new(),
            };
        };
        let prev = self.data.records[idx].clone();
        let RemediationAction::TemporaryFirewallBlock(block) = prev.context.action;
        if audit
            .emit_remediation(
                "remediation_rollback_initiated",
                Some(actor_uid),
                remediation_id,
                Some(&block),
                reason,
            )
            .is_err()
        {
            return RemediationResponse {
                request_id,
                ack: ACK_FAILED,
                items: Vec::new(),
            };
        }
        let nft_path = resolve_nft_path(&self.config);
        if execute_rollback(
            &nft_path,
            &mut self.data.records[idx],
            &block,
            Some(actor_uid),
            reason,
            now_secs,
        )
        .is_err()
        {
            self.data.records[idx] = prev;
            let _ = audit.emit_remediation(
                "remediation_failed",
                Some(actor_uid),
                remediation_id,
                Some(&block),
                "rollback failed",
            );
            return RemediationResponse {
                request_id,
                ack: ACK_FAILED,
                items: Vec::new(),
            };
        }
        if audit
            .emit_remediation(
                "remediation_rollback_completed",
                Some(actor_uid),
                remediation_id,
                Some(&block),
                reason,
            )
            .is_err()
            || self.store.save(&self.data).is_err()
        {
            self.data.records[idx] = prev;
            return RemediationResponse {
                request_id,
                ack: ACK_FAILED,
                items: Vec::new(),
            };
        }
        RemediationResponse {
            request_id,
            ack: ACK_OK,
            items: vec![to_wire_item(&self.data.records[idx])],
        }
    }
}

fn to_wire_item(rec: &RemediationRecord) -> RemediationWireItem {
    let RemediationAction::TemporaryFirewallBlock(b) = rec.context.action;
    RemediationWireItem {
        id: rec.context.id.get(),
        state: rec.state as u8,
        risk_score: rec.context.risk_score,
        source: b.source,
        protocol: b.protocol.number(),
        port: b.port,
        duration_secs: u32::try_from(b.duration_secs).unwrap_or(u32::MAX),
        vector: sanitise_summary(&rec.context.attack_vector, 128),
        evidence: sanitise_summary(&rec.context.evidence, 192),
    }
}
