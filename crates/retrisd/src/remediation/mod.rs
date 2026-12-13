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
use executor::{apply_block, build_lockout_context, precheck_block, resolve_nft_path};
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
