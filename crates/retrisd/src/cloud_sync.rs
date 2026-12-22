//! Opt-in background cloud auto-sync worker for `retrisd` (TASK-026).
//!
//! Runs on a dedicated non-blocking background `std::thread` when
//! `DaemonConfig::cloud_sync_enabled` is `true`, reusing `retris_core::cloud`
//! (`0` new external Cargo crates) under T1 read-only boundaries (`D-021-06`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use retris_core::cloud::transport::{
    generate_nonce_hex, invoke_curl_get, invoke_curl_post, invoke_curl_post_bounded,
    read_os_release, read_uptime_secs, DEFAULT_CURL_PATH,
};
use retris_core::cloud::{
    apply_verified_policy, claim_verified_remote_op, complete_claimed_remote_op,
    compute_state_hash, encode_ingest_batch, load_credentials, load_effective_policy,
    lookup_rollback_target, mark_report_synced, parse_strict_lowercase_uuid_v4,
    recover_interrupted_claims, sanitize_remote_summary, save_credentials, sign_request_hmac,
    snapshot_unsynced_reports_after, validate_policy_signing_public_keys,
    validate_remote_op_signing_public_keys, verify_remote_op_envelope, AlertSummary, BackoffState,
    ClaimOutcome, EffectivePolicy, HostHeartbeat, IngestBatch, PolicyApplyOutcome, PolicyPayloadV1,
    PostureSummary, RemoteExecOutcome, RemoteOpLocalRecord, RemoteOpPayloadV1, RemoteOpStatus,
    SyncRingBuffer, CLOUD_SCHEMA_VERSION, MAX_RING_BATCHES, MAX_RING_BYTES,
};
use retris_core::vuln::sync::{format_rfc3339_utc, validate_source_url};
use retris_core::{
    BlockProtocol, BlockRequest, DaemonConfig, FirewallContext, JsonlContext, JsonlEvent,
    PatchProposal, PatchTarget, VERSION,
};

use crate::remediation::{RemediationAuditSink, RemediationCoordinator};

/// Thread-safe JSONL audit sink for cloud sync / remote-op lifecycle events (shared with IPC `Output`).
pub trait CloudAuditSink: Send + Sync {
    fn emit_jsonl(&self, event: &JsonlEvent) -> retris_core::Result<()>;
    fn emit_raw_jsonl(&self, line: &str) -> retris_core::Result<()>;
}

const INGEST_PATH: &str = "/v1/ingest/batch";
const POLICY_PULL_PATH: &str = "/v1/agent/policy";
const REMOTE_OP_PULL_PATH: &str = "/v1/agent/remote-ops";
const REMOTE_OP_POLL_INTERVAL_SECS: u64 = 60;
const REMOTE_OP_REPORT_RETRY_PER_TICK: usize = 2;
const SNAPSHOT_CHANNEL_CAP: usize = 4;
const MAX_DRAIN_PER_TICK: usize = 32;

/// Cloud auto-sync configuration extracted from [`DaemonConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudSyncConfig {
    pub enabled: bool,
    pub state_dir: Option<PathBuf>,
    pub interval_secs: u64,
    pub curl_path: PathBuf,
    pub timeout_secs: u64,
    pub allow_localhost: bool,
    pub allow_remote_policy: bool,
    pub policy_signing_public_keys: Vec<String>,
    pub allow_remote_approval: bool,
    pub remote_op_signing_public_keys: Vec<String>,
}

impl From<&DaemonConfig> for CloudSyncConfig {
    fn from(cfg: &DaemonConfig) -> Self {
        Self {
            enabled: cfg.cloud_sync_enabled,
            state_dir: cfg.cloud_sync_state_dir.as_deref().map(PathBuf::from),
            interval_secs: cfg.cloud_sync_interval_secs,
            curl_path: cfg
                .cloud_sync_curl_path
                .as_deref()
                .map(PathBuf::from)
                .unwrap_or_else(|| PathBuf::from(DEFAULT_CURL_PATH)),
            timeout_secs: cfg.cloud_sync_timeout_secs,
            allow_localhost: cfg.cloud_sync_allow_localhost,
            allow_remote_policy: cfg.allow_remote_policy,
            policy_signing_public_keys: cfg.policy_signing_public_keys.clone(),
            allow_remote_approval: cfg.allow_remote_approval,
            remote_op_signing_public_keys: cfg.remote_op_signing_public_keys.clone(),
        }
    }
}

/// Latest filtered host summary snapshot sent from the daemon scan loop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudSyncSnapshot {
    pub posture: PostureSummary,
    pub alerts: Vec<AlertSummary>,
}

/// Outcome of a single `CloudSyncWorker::sync_tick` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudSyncOutcome {
    Disabled,
    NotEnrolledOrDisabled,
    SkippedRevoked,
    Synced {
        http_status: u16,
        delta_unchanged: bool,
    },
    Deferred {
        buffered: usize,
        next_delay_secs: u64,
        reason: String,
    },
    Revoked {
        http_status: u16,
    },
    Error {
        reason: String,
    },
}

/// Format an operational JSONL event for `cloud_sync_*` outcomes (zero secret leakage).
pub fn format_cloud_sync_event_jsonl(ts: &str, outcome: &CloudSyncOutcome) -> Option<String> {
    let (event_type, detail) = match outcome {
        CloudSyncOutcome::Disabled | CloudSyncOutcome::NotEnrolledOrDisabled => return None,
        CloudSyncOutcome::SkippedRevoked => (
            "cloud_sync_revoked",
            "\"revoked\":true,\"detail\":\"halted\"".to_string(),
        ),
        CloudSyncOutcome::Synced {
            http_status,
            delta_unchanged: true,
        } => (
            "cloud_sync_skipped_unchanged",
            format!("\"http_status\":{http_status},\"heartbeat_sent\":true"),
        ),
        CloudSyncOutcome::Synced {
            http_status,
            delta_unchanged: false,
        } => (
            "cloud_sync_ok",
            format!("\"http_status\":{http_status},\"heartbeat_sent\":true"),
        ),
        CloudSyncOutcome::Deferred {
            buffered,
            next_delay_secs,
            reason,
        } => (
            "cloud_sync_deferred",
            format!(
                "\"buffered\":{buffered},\"next_delay_secs\":{next_delay_secs},\"reason\":\"{}\"",
                escape_json_str(reason)
            ),
        ),
        CloudSyncOutcome::Revoked { http_status } => (
            "cloud_sync_revoked",
            format!("\"http_status\":{http_status},\"revoked\":true"),
        ),
        CloudSyncOutcome::Error { reason } => (
            "cloud_sync_error",
            format!("\"reason\":\"{}\"", escape_json_str(reason)),
        ),
    };
    Some(format!(
        "{{\"timestamp\":\"{}\",\"event_type\":\"{event_type}\",{detail}}}",
        escape_json_str(ts)
    ))
}

fn escape_json_str(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => {}
            c => out.push(c),
        }
    }
    out
}

/// Stateful worker managing delta-skip hashing, bounded ring buffer, backoff, and T2 policy pull.
#[derive(Debug)]
pub struct CloudSyncWorker {
    config: CloudSyncConfig,
    buffer: SyncRingBuffer,
    in_flight: Option<String>,
    backoff: BackoffState,
    last_state_hash: Option<String>,
    scan_interval_secs: Arc<AtomicU64>,
    base_scan_interval_secs: u64,
    effective_sync_interval_secs: u64,
    effective_sync_timeout_secs: u64,
    last_expired_revision: Option<u64>,
    last_unchanged_revision: Option<u64>,
    last_rejected_reason: Option<String>,
    last_retried_report_op_id: Option<String>,
}

impl CloudSyncWorker {
    /// Construct a new worker from [`CloudSyncConfig`].
    pub fn new(config: CloudSyncConfig) -> Self {
        let base_scan = retris_core::monitor::DEFAULT_SCAN_INTERVAL_SECS;
        Self::new_with_scan_interval(config, Arc::new(AtomicU64::new(base_scan)), base_scan)
    }

    /// Construct a new worker sharing the daemon's live scan interval atomic.
    pub fn new_with_scan_interval(
        config: CloudSyncConfig,
        scan_interval_secs: Arc<AtomicU64>,
        base_scan_interval_secs: u64,
    ) -> Self {
        let sync_interval = config.interval_secs;
        let sync_timeout = config.timeout_secs;
        Self {
            config,
            buffer: SyncRingBuffer::new(MAX_RING_BYTES, MAX_RING_BATCHES),
            in_flight: None,
            backoff: BackoffState::default(),
            last_state_hash: None,
            scan_interval_secs,
            base_scan_interval_secs,
            effective_sync_interval_secs: sync_interval,
            effective_sync_timeout_secs: sync_timeout,
            last_expired_revision: None,
            last_unchanged_revision: None,
            last_rejected_reason: None,
            last_retried_report_op_id: None,
        }
    }

    pub fn effective_sync_interval_secs(&self) -> u64 {
        self.effective_sync_interval_secs
    }

    pub fn effective_sync_timeout_secs(&self) -> u64 {
        self.effective_sync_timeout_secs
    }

    pub fn effective_scan_interval_secs(&self) -> u64 {
        self.scan_interval_secs.load(Ordering::Relaxed)
    }

    fn apply_tuning_in_memory(&mut self, payload: Option<&PolicyPayloadV1>) {
        let scan = payload
            .and_then(|p| p.scan_interval_secs)
            .unwrap_or(self.base_scan_interval_secs)
            .clamp(10, 3600);
        let sync_int = payload
            .and_then(|p| p.cloud_sync_interval_secs)
            .unwrap_or(self.config.interval_secs)
            .clamp(60, 3600);
        let sync_to = payload
            .and_then(|p| p.cloud_sync_timeout_secs)
            .unwrap_or(self.config.timeout_secs)
            .clamp(1, 60);
        self.scan_interval_secs.store(scan, Ordering::Relaxed);
        self.effective_sync_interval_secs = sync_int;
        self.effective_sync_timeout_secs = sync_to;
    }

    fn emit_policy_event(now_unix: u64, event_type: &str, detail_json: &str) {
        let ts = format_rfc3339_utc(i64::try_from(now_unix).unwrap_or(0))
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        eprintln!(
            "{{\"timestamp\":\"{}\",\"event_type\":\"{event_type}\",{detail_json}}}",
            escape_json_str(&ts)
        );
    }

    fn emit_remote_op_event(
        audit: Option<&Arc<dyn CloudAuditSink>>,
        now_unix: u64,
        event_type: &str,
        operation_id: Option<&str>,
        summary: &str,
    ) {
        let ts = format_rfc3339_utc(i64::try_from(now_unix).unwrap_or(0))
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let clean_summary = sanitize_remote_summary(summary);
        let line = serde_json::json!({
            "timestamp": ts,
            "event_type": event_type,
            "operation_id": operation_id,
            "summary": clean_summary,
        })
        .to_string();
        if let Some(sink) = audit {
            let _ = sink.emit_raw_jsonl(&line);
            return;
        }
        eprintln!("{line}");
    }

    /// Startup crash recovery for interrupted `claimed` records (never re-executes).
    pub fn recover_remote_ops_on_startup(
        &self,
        now_unix: u64,
        audit: Option<&Arc<dyn CloudAuditSink>>,
    ) {
        if !self.config.allow_remote_approval {
            return;
        }
        let Some(state_dir) = self.config.state_dir.as_deref() else {
            return;
        };
        let now_i64 = i64::try_from(now_unix).unwrap_or(0);
        match recover_interrupted_claims(state_dir, now_i64) {
            Ok(recovered) => {
                for r in recovered {
                    Self::emit_remote_op_event(
                        audit,
                        now_unix,
                        "remote_op_failed",
                        Some(&r.operation_id),
                        &r.summary,
                    );
                }
            }
            Err(e) => {
                Self::emit_remote_op_event(
                    audit,
                    now_unix,
                    "remote_op_rejected",
                    None,
                    e.message(),
                );
            }
        }
    }

    fn post_remote_op_report(
        &mut self,
        state_dir: &std::path::Path,
        creds: &mut retris_core::cloud::CloudCredentials,
        base_url: &str,
        rec: &RemoteOpLocalRecord,
        now_unix: u64,
    ) -> bool {
        if parse_strict_lowercase_uuid_v4(&rec.operation_id).is_err() {
            return false;
        }
        let report_path = format!("/v1/agent/remote-ops/{}/report", rec.operation_id);
        let mut body_obj = serde_json::json!({
            "envelope_hash_sha256": rec.envelope_hash_sha256,
            "status": rec.status.as_str(),
            "rollback_triggered": rec.rollback_triggered,
            "reboot_required": rec.reboot_required,
            "summary": sanitize_remote_summary(&rec.summary),
        });
        if let Some(id) = rec.local_remediation_id {
            if let Some(map) = body_obj.as_object_mut() {
                map.insert("local_remediation_id".to_string(), serde_json::json!(id));
            }
        }
        let Ok(raw_body) = serde_json::to_vec(&body_obj) else {
            return false;
        };
        let Ok(nonce) = generate_nonce_hex() else {
            return false;
        };
        let Ok(sig) = sign_request_hmac(
            &creds.secret_hex,
            "POST",
            &report_path,
            now_unix,
            &nonce,
            &raw_body,
        ) else {
            return false;
        };
        let endpoint = format!("{}{}", base_url.trim_end_matches('/'), report_path);
        match invoke_curl_post_bounded(
            &self.config.curl_path,
            &endpoint,
            self.effective_sync_timeout_secs,
            &creds.host_id,
            now_unix,
            &nonce,
            &sig,
            &raw_body,
        ) {
            Ok(resp) if resp.status == 200 || resp.status == 409 => {
                mark_report_synced(state_dir, &rec.operation_id).is_ok()
            }
            Ok(resp) if resp.status == 401 || resp.status == 403 => {
                self.backoff.record_revoked();
                creds.revoked = true;
                let _ = save_credentials(state_dir, creds);
                false
            }
            _ => false,
        }
    }

    fn execute_remote_op_payload(
        state_dir: &std::path::Path,
        proc_root: &std::path::Path,
        payload: &RemoteOpPayloadV1,
        now_unix: u64,
        remediation: Option<&Arc<Mutex<RemediationCoordinator>>>,
        audit: Option<&Arc<dyn CloudAuditSink>>,
    ) -> RemoteExecOutcome {
        let Some(coord_lock) = remediation else {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RejectedByAgent,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "remediation coordinator disabled".to_string(),
            };
        };

        // Resolve local rollback mapping BEFORE locking RemediationCoordinator (never hold remote-ops.state.lock over execution).
        let rollback_target = if let RemoteOpPayloadV1::PackagePatchRollback {
            target_operation_id,
        } = payload
        {
            match lookup_rollback_target(state_dir, target_operation_id) {
                Ok(Some(pair)) => Some(pair),
                Ok(None) => {
                    return RemoteExecOutcome {
                        status: RemoteOpStatus::RejectedByAgent,
                        local_remediation_id: None,
                        rollback_triggered: false,
                        reboot_required: false,
                        summary: "target_operation_id not found locally or not eligible"
                            .to_string(),
                    };
                }
                Err(_) => {
                    return RemoteExecOutcome {
                        status: RemoteOpStatus::Failed,
                        local_remediation_id: None,
                        rollback_triggered: false,
                        reboot_required: false,
                        summary: "failed reading local remote-ops state".to_string(),
                    };
                }
            }
        } else {
            None
        };

        // Lock order: RemediationCoordinator -> Output (matches ipc.rs).
        let Ok(mut coord) = coord_lock.lock() else {
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "remediation lock poisoned".to_string(),
            };
        };
        let mut sink = CloudRemedAudit { audit, now_unix };
        let reason = "remote approved operation";

        match payload {
            RemoteOpPayloadV1::TemporaryFirewallBlock {
                source,
                protocol,
                port,
                duration_secs,
            } => {
                let Ok(ip) = retris_core::cloud::parse_canonical_ipv4(source) else {
                    return RemoteExecOutcome {
                        status: RemoteOpStatus::RejectedByAgent,
                        local_remediation_id: None,
                        rollback_triggered: false,
                        reboot_required: false,
                        summary: "invalid source IPv4".to_string(),
                    };
                };
                let Ok(proto) = BlockProtocol::parse(protocol) else {
                    return RemoteExecOutcome {
                        status: RemoteOpStatus::RejectedByAgent,
                        local_remediation_id: None,
                        rollback_triggered: false,
                        reboot_required: false,
                        summary: "invalid protocol".to_string(),
                    };
                };
                let block = BlockRequest {
                    source: ip,
                    protocol: proto,
                    port: *port,
                    duration_secs: u64::from(*duration_secs),
                };
                coord.execute_remote_firewall_block(block, reason, proc_root, now_unix, &mut sink)
            }
            RemoteOpPayloadV1::FirewallUnblock {
                source,
                protocol,
                port,
            } => {
                let Ok(ip) = retris_core::cloud::parse_canonical_ipv4(source) else {
                    return RemoteExecOutcome {
                        status: RemoteOpStatus::RejectedByAgent,
                        local_remediation_id: None,
                        rollback_triggered: false,
                        reboot_required: false,
                        summary: "invalid source IPv4".to_string(),
                    };
                };
                let Ok(proto) = BlockProtocol::parse(protocol) else {
                    return RemoteExecOutcome {
                        status: RemoteOpStatus::RejectedByAgent,
                        local_remediation_id: None,
                        rollback_triggered: false,
                        reboot_required: false,
                        summary: "invalid protocol".to_string(),
                    };
                };
                let block = BlockRequest {
                    source: ip,
                    protocol: proto,
                    port: *port,
                    duration_secs: retris_core::MIN_BLOCK_DURATION_SECS,
                };
                coord.execute_remote_firewall_unblock(block, reason, proc_root, now_unix, &mut sink)
            }
            RemoteOpPayloadV1::PackagePatch {
                targets,
                exposure_correlated,
            } => {
                let patch_targets: Vec<PatchTarget> = targets
                    .iter()
                    .map(|t| PatchTarget {
                        name: t.name.clone(),
                        fixed_evr: t.fixed_evr.clone(),
                    })
                    .collect();
                let Ok(proposal) = PatchProposal::new(patch_targets, *exposure_correlated) else {
                    return RemoteExecOutcome {
                        status: RemoteOpStatus::RejectedByAgent,
                        local_remediation_id: None,
                        rollback_triggered: false,
                        reboot_required: false,
                        summary: "invalid patch proposal".to_string(),
                    };
                };
                coord.execute_remote_package_patch(proposal, reason, now_unix, &mut sink)
            }
            RemoteOpPayloadV1::PackagePatchRollback { .. } => {
                let Some((local_id, expected_digest)) = rollback_target else {
                    return RemoteExecOutcome {
                        status: RemoteOpStatus::RejectedByAgent,
                        local_remediation_id: None,
                        rollback_triggered: false,
                        reboot_required: false,
                        summary: "rollback target unavailable".to_string(),
                    };
                };
                coord.execute_remote_patch_rollback(
                    local_id,
                    &expected_digest,
                    reason,
                    now_unix,
                    &mut sink,
                )
            }
        }
    }

    /// Execute one T3/T4 remote-op poll tick (independent `60s` cadence, spec §7 steps 1–9).
    /// When `allow_remote_approval == false`, returns immediately with zero HTTP calls.
    pub fn remote_ops_tick(
        &mut self,
        now_unix: u64,
        proc_root: &std::path::Path,
        remediation: Option<&Arc<Mutex<RemediationCoordinator>>>,
        audit: Option<&Arc<dyn CloudAuditSink>>,
    ) {
        self.remote_ops_tick_with_clock(|| now_unix, proc_root, remediation, audit);
    }

    /// Variant accepting a live wall-clock closure so long-running `package_patch` /
    /// `package_patch_rollback` (`HELPER_TIMEOUT = 900s`) sign post-execution reports and
    /// subsequent requests with a fresh timestamp (avoids `401 timestamp_skew` auto-revocation).
    pub fn remote_ops_tick_with_clock<F>(
        &mut self,
        now_fn: F,
        proc_root: &std::path::Path,
        remediation: Option<&Arc<Mutex<RemediationCoordinator>>>,
        audit: Option<&Arc<dyn CloudAuditSink>>,
    ) where
        F: Fn() -> u64,
    {
        if !self.config.allow_remote_approval || self.backoff.is_revoked() {
            return;
        }
        let Some(state_dir) = self.config.state_dir.clone() else {
            return;
        };
        let now_unix = now_fn();

        // Step 1: Validate pinned keys (and disjointness from T2 keys).
        let Ok(pinned_keys) =
            validate_remote_op_signing_public_keys(&self.config.remote_op_signing_public_keys)
        else {
            Self::emit_remote_op_event(
                audit,
                now_unix,
                "remote_op_rejected",
                None,
                "invalid_remote_op_signing_public_keys",
            );
            return;
        };
        let overlaps_t2 = self.config.remote_op_signing_public_keys.iter().any(|ro| {
            self.config
                .policy_signing_public_keys
                .iter()
                .any(|t2| ro.trim().eq_ignore_ascii_case(t2.trim()))
        });
        if overlaps_t2 {
            Self::emit_remote_op_event(
                audit,
                now_unix,
                "remote_op_rejected",
                None,
                "remote_op_key_overlaps_policy_key",
            );
            return;
        }

        let Ok(Some(mut creds)) = load_credentials(&state_dir) else {
            return;
        };
        if creds.revoked || !creds.enabled {
            return;
        }
        let Ok(base_url) = validate_source_url(&creds.api_base_url, self.config.allow_localhost)
        else {
            return;
        };

        // Step 2: Retry up to 2 unsynced reports round-robin (lock NOT held over HTTP).
        if let Ok(pending) = snapshot_unsynced_reports_after(
            &state_dir,
            REMOTE_OP_REPORT_RETRY_PER_TICK,
            self.last_retried_report_op_id.as_deref(),
        ) {
            if let Some(last) = pending.last() {
                self.last_retried_report_op_id = Some(last.operation_id.clone());
            } else {
                self.last_retried_report_op_id = None;
            }
            for rec in &pending {
                let report_now = now_fn();
                let _ =
                    self.post_remote_op_report(&state_dir, &mut creds, &base_url, rec, report_now);
                if self.backoff.is_revoked() {
                    return;
                }
            }
        }

        // Step 3: Pull GET /v1/agent/remote-ops with fresh timestamp.
        let pull_now = now_fn();
        let pull_now_i64 = i64::try_from(pull_now).unwrap_or(0);
        let Ok(nonce) = generate_nonce_hex() else {
            return;
        };
        let Ok(sig) = sign_request_hmac(
            &creds.secret_hex,
            "GET",
            REMOTE_OP_PULL_PATH,
            pull_now,
            &nonce,
            b"",
        ) else {
            return;
        };
        let endpoint = format!("{}{}", base_url.trim_end_matches('/'), REMOTE_OP_PULL_PATH);
        let resp = match invoke_curl_get(
            &self.config.curl_path,
            &endpoint,
            self.effective_sync_timeout_secs,
            &creds.host_id,
            pull_now,
            &nonce,
            &sig,
        ) {
            Ok(r) => r,
            Err(e) => {
                Self::emit_remote_op_event(
                    audit,
                    now_fn(),
                    "remote_op_rejected",
                    None,
                    e.message(),
                );
                return;
            }
        };

        if resp.status == 204 {
            return;
        }
        if resp.status == 401 || resp.status == 403 {
            self.backoff.record_revoked();
            creds.revoked = true;
            let _ = save_credentials(&state_dir, &creds);
            return;
        }
        if resp.status != 200 {
            Self::emit_remote_op_event(
                audit,
                now_fn(),
                "remote_op_rejected",
                None,
                &format!("http_{}", resp.status),
            );
            return;
        }

        // Step 4: Strict verification before lock/write.
        let verified =
            match verify_remote_op_envelope(&resp.body, &creds.host_id, &pinned_keys, pull_now_i64)
            {
                Ok(v) => v,
                Err(e) => {
                    Self::emit_remote_op_event(
                        audit,
                        now_fn(),
                        "remote_op_rejected",
                        None,
                        e.message(),
                    );
                    return;
                }
            };

        // Steps 5–8: Lock, cross-store tenant pin, anti-replay, anti-eviction, write-ahead claim.
        let claim_now = now_fn();
        let claim = match claim_verified_remote_op(
            &state_dir,
            &verified,
            i64::try_from(claim_now).unwrap_or(0),
        ) {
            Ok(c) => c,
            Err(e) => {
                Self::emit_remote_op_event(
                    audit,
                    claim_now,
                    "remote_op_rejected",
                    Some(&verified.envelope.operation_id),
                    e.message(),
                );
                return;
            }
        };
        match claim {
            ClaimOutcome::Rejected(reason) => {
                Self::emit_remote_op_event(
                    audit,
                    claim_now,
                    "remote_op_rejected",
                    Some(&verified.envelope.operation_id),
                    reason,
                );
                return;
            }
            ClaimOutcome::PendingReportRetry(rec) => {
                let _ =
                    self.post_remote_op_report(&state_dir, &mut creds, &base_url, &rec, now_fn());
                return;
            }
            ClaimOutcome::Claimed(_) => {
                Self::emit_remote_op_event(
                    audit,
                    claim_now,
                    "remote_op_claimed",
                    Some(&verified.envelope.operation_id),
                    verified.envelope.payload.op_type_str(),
                );
            }
        }

        // Step 9: Execute typed op (lock NOT held on remote-ops.state.lock), then sample FRESH
        // timestamp for persistence, JSONL audit, and HMAC report signing.
        let outcome = Self::execute_remote_op_payload(
            &state_dir,
            proc_root,
            &verified.envelope.payload,
            claim_now,
            remediation,
            audit,
        );
        let post_now = now_fn();
        let post_now_i64 = i64::try_from(post_now).unwrap_or(0);
        let completed = match complete_claimed_remote_op(
            &state_dir,
            &verified.envelope.operation_id,
            &outcome,
            post_now_i64,
        ) {
            Ok(rec) => rec,
            Err(e) => {
                Self::emit_remote_op_event(
                    audit,
                    post_now,
                    "remote_op_failed",
                    Some(&verified.envelope.operation_id),
                    e.message(),
                );
                return;
            }
        };

        if matches!(
            completed.status,
            RemoteOpStatus::Verified
                | RemoteOpStatus::RolledBack
                | RemoteOpStatus::RollbackFailed
                | RemoteOpStatus::Failed
        ) {
            Self::emit_remote_op_event(
                audit,
                post_now,
                "remote_op_executed",
                Some(&completed.operation_id),
                completed.op_type.as_str(),
            );
        }

        let event_type = match completed.status {
            RemoteOpStatus::Verified => "remote_op_verified",
            RemoteOpStatus::RolledBack => "remote_op_rolled_back",
            RemoteOpStatus::RollbackFailed => "remote_op_rollback_failed",
            RemoteOpStatus::PrecheckFailed => "remote_op_precheck_failed",
            RemoteOpStatus::RejectedByAgent => "remote_op_rejected",
            RemoteOpStatus::Failed | RemoteOpStatus::Claimed => "remote_op_failed",
        };
        Self::emit_remote_op_event(
            audit,
            post_now,
            event_type,
            Some(&completed.operation_id),
            &completed.summary,
        );

        let _ = self.post_remote_op_report(&state_dir, &mut creds, &base_url, &completed, now_fn());
    }

    /// Reload Class A `policy.state` (picking up offline rollbacks & active expiry),
    /// then pull `GET /v1/agent/policy` when `allow_remote_policy == true`.
    pub fn policy_pull_tick(&mut self, now_unix: u64) {
        if !self.config.allow_remote_policy || self.backoff.is_revoked() {
            return;
        }
        let Some(state_dir) = self.config.state_dir.clone() else {
            return;
        };
        let now_i64 = i64::try_from(now_unix).unwrap_or(0);

        // Step 1: Reload local policy.state & handle offline rollback/expiry before network pull.
        match load_effective_policy(&state_dir, now_i64) {
            Ok(EffectivePolicy::Active { payload, .. }) => {
                self.apply_tuning_in_memory(Some(&payload));
                self.last_expired_revision = None;
                self.last_rejected_reason = None;
            }
            Ok(EffectivePolicy::Inactive { .. }) => {
                self.apply_tuning_in_memory(None);
                self.last_expired_revision = None;
                self.last_rejected_reason = None;
            }
            Ok(EffectivePolicy::Expired { state }) => {
                self.apply_tuning_in_memory(None);
                if self.last_expired_revision != Some(state.active_revision) {
                    self.last_expired_revision = Some(state.active_revision);
                    Self::emit_policy_event(
                        now_unix,
                        "policy_expired",
                        &format!("\"revision\":{}", state.active_revision),
                    );
                }
            }
            Err(_) => {
                self.apply_tuning_in_memory(None);
                Self::emit_policy_event(
                    now_unix,
                    "policy_rejected",
                    "\"reason\":\"policy_state_error\"",
                );
                return;
            }
        }

        let Ok(pinned_keys) =
            validate_policy_signing_public_keys(&self.config.policy_signing_public_keys)
        else {
            Self::emit_policy_event(
                now_unix,
                "policy_rejected",
                "\"reason\":\"invalid_pinned_keys\"",
            );
            return;
        };

        let Ok(Some(mut creds)) = load_credentials(&state_dir) else {
            return;
        };
        if creds.revoked || !creds.enabled {
            return;
        }
        let Ok(base_url) = validate_source_url(&creds.api_base_url, self.config.allow_localhost)
        else {
            return;
        };
        let Ok(nonce) = generate_nonce_hex() else {
            return;
        };
        let Ok(sig) = sign_request_hmac(
            &creds.secret_hex,
            "GET",
            POLICY_PULL_PATH,
            now_unix,
            &nonce,
            b"",
        ) else {
            return;
        };

        let endpoint = format!("{}{}", base_url.trim_end_matches('/'), POLICY_PULL_PATH);
        match invoke_curl_get(
            &self.config.curl_path,
            &endpoint,
            self.effective_sync_timeout_secs,
            &creds.host_id,
            now_unix,
            &nonce,
            &sig,
        ) {
            Ok(resp) if resp.status == 204 => {}
            Ok(resp) if resp.status == 401 || resp.status == 403 => {
                self.backoff.record_revoked();
                creds.revoked = true;
                let _ = save_credentials(&state_dir, &creds);
            }
            Ok(resp) if resp.status == 200 => {
                match apply_verified_policy(
                    &state_dir,
                    &resp.body,
                    &creds.host_id,
                    &pinned_keys,
                    now_i64,
                ) {
                    Ok(PolicyApplyOutcome::Applied {
                        revision,
                        policy_id,
                        payload,
                    }) => {
                        self.apply_tuning_in_memory(Some(&payload));
                        self.last_expired_revision = None;
                        self.last_unchanged_revision = None;
                        self.last_rejected_reason = None;
                        Self::emit_policy_event(
                            now_unix,
                            "policy_applied",
                            &format!(
                                "\"revision\":{revision},\"policy_id\":\"{}\"",
                                escape_json_str(&policy_id)
                            ),
                        );
                    }
                    Ok(PolicyApplyOutcome::Unchanged { revision }) => {
                        if self.last_unchanged_revision != Some(revision) {
                            self.last_unchanged_revision = Some(revision);
                            Self::emit_policy_event(
                                now_unix,
                                "policy_unchanged",
                                &format!("\"revision\":{revision}"),
                            );
                        }
                    }
                    Err(e) => {
                        let reason = e.message().to_string();
                        if self.last_rejected_reason.as_deref() != Some(reason.as_str()) {
                            self.last_rejected_reason = Some(reason.clone());
                            Self::emit_policy_event(
                                now_unix,
                                "policy_rejected",
                                &format!("\"reason\":\"{}\"", escape_json_str(&reason)),
                            );
                        }
                    }
                }
            }
            Ok(resp) => {
                Self::emit_policy_event(
                    now_unix,
                    "policy_rejected",
                    &format!("\"reason\":\"http_{}\"", resp.status),
                );
            }
            Err(e) => {
                Self::emit_policy_event(
                    now_unix,
                    "policy_rejected",
                    &format!("\"reason\":\"{}\"", escape_json_str(e.message())),
                );
            }
        }
    }

    pub fn buffer_len(&self) -> usize {
        self.buffer.len() + usize::from(self.in_flight.is_some())
    }

    pub fn buffer_bytes(&self) -> usize {
        self.buffer.total_bytes() + self.in_flight.as_ref().map_or(0, String::len)
    }

    pub fn next_delay_secs(&self) -> u64 {
        self.backoff.next_delay_secs()
    }

    pub fn is_revoked(&self) -> bool {
        self.backoff.is_revoked()
    }

    pub fn last_state_hash(&self) -> Option<&str> {
        self.last_state_hash.as_deref()
    }

    /// Execute one sync tick using the latest filtered snapshot.
    pub fn sync_tick(&mut self, snapshot: &CloudSyncSnapshot, now_unix: u64) -> CloudSyncOutcome {
        if !self.config.enabled {
            return CloudSyncOutcome::Disabled;
        }
        if self.backoff.is_revoked() {
            return CloudSyncOutcome::SkippedRevoked;
        }
        let Some(ref state_dir) = self.config.state_dir else {
            return CloudSyncOutcome::Error {
                reason: "cloud_sync_state_dir missing".to_string(),
            };
        };

        let mut creds = match load_credentials(state_dir) {
            Ok(Some(c)) => c,
            Ok(None) => return CloudSyncOutcome::NotEnrolledOrDisabled,
            Err(e) => {
                return CloudSyncOutcome::Error {
                    reason: format!("load_credentials: {e}"),
                }
            }
        };

        if creds.revoked {
            self.backoff.record_revoked();
            return CloudSyncOutcome::SkippedRevoked;
        }
        if !creds.enabled {
            return CloudSyncOutcome::NotEnrolledOrDisabled;
        }

        let base_url = match validate_source_url(&creds.api_base_url, self.config.allow_localhost) {
            Ok(u) => u,
            Err(e) => {
                return CloudSyncOutcome::Error {
                    reason: format!("invalid api_base_url: {e}"),
                }
            }
        };

        let state_hash = compute_state_hash(Some(&snapshot.posture), &snapshot.alerts, &[]);
        let persisted_hash =
            (!creds.last_state_hash.is_empty()).then_some(creds.last_state_hash.as_str());
        let prev_hash = self.last_state_hash.as_deref().or(persisted_hash);
        let delta_unchanged = prev_hash == Some(state_hash.as_str());

        let now_utc = format_rfc3339_utc(i64::try_from(now_unix).unwrap_or(0))
            .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
        let (distro, distro_version) = read_os_release();
        let batch = IngestBatch {
            schema_version: CLOUD_SCHEMA_VERSION,
            host_heartbeat: HostHeartbeat {
                host_id: creds.host_id.clone(),
                agent_version: VERSION.to_string(),
                distro,
                distro_version,
                uptime_secs: read_uptime_secs(),
                sync_ts_utc: now_utc.clone(),
                state_hash: state_hash.clone(),
            },
            posture_summary: if delta_unchanged {
                None
            } else {
                Some(snapshot.posture.clone())
            },
            alert_summary: if delta_unchanged {
                Vec::new()
            } else {
                snapshot.alerts.clone()
            },
            vuln_summary: Vec::new(),
        };

        let encoded = match encode_ingest_batch(&batch) {
            Ok(s) => s,
            Err(e) => {
                return CloudSyncOutcome::Error {
                    reason: format!("encode_ingest_batch: {e}"),
                }
            }
        };

        if !self.buffer.push(encoded) {
            return CloudSyncOutcome::Error {
                reason: "batch exceeds ring buffer byte limit".to_string(),
            };
        }

        let endpoint = format!("{}{}", base_url.trim_end_matches('/'), INGEST_PATH);
        let mut last_status = 200u16;
        let mut drained = 0usize;

        while drained < MAX_DRAIN_PER_TICK {
            let next_body = match self.in_flight.take() {
                Some(b) => Some(b),
                None => self.buffer.pop_front(),
            };
            let Some(body) = next_body else {
                break;
            };

            let nonce = match generate_nonce_hex() {
                Ok(n) => n,
                Err(e) => {
                    self.in_flight = Some(body);
                    self.backoff.record_failure();
                    return CloudSyncOutcome::Deferred {
                        buffered: self.buffer_len(),
                        next_delay_secs: self.backoff.next_delay_secs(),
                        reason: format!("nonce: {e}"),
                    };
                }
            };

            let sig = match sign_request_hmac(
                &creds.secret_hex,
                "POST",
                INGEST_PATH,
                now_unix,
                &nonce,
                body.as_bytes(),
            ) {
                Ok(s) => s,
                Err(e) => {
                    self.in_flight = Some(body);
                    return CloudSyncOutcome::Error {
                        reason: format!("sign_request_hmac: {e}"),
                    };
                }
            };

            match invoke_curl_post(
                &self.config.curl_path,
                &endpoint,
                self.effective_sync_timeout_secs,
                &creds.host_id,
                now_unix,
                &nonce,
                &sig,
                body.as_bytes(),
            ) {
                Ok(code) if (200..=299).contains(&code) => {
                    last_status = code;
                    drained += 1;
                }
                Ok(code) if code == 401 || code == 403 => {
                    self.backoff.record_revoked();
                    creds.revoked = true;
                    let _ = save_credentials(state_dir, &creds);
                    return CloudSyncOutcome::Revoked { http_status: code };
                }
                Ok(code) => {
                    self.in_flight = Some(body);
                    self.backoff.record_failure();
                    return CloudSyncOutcome::Deferred {
                        buffered: self.buffer_len(),
                        next_delay_secs: self.backoff.next_delay_secs(),
                        reason: format!("http {code}"),
                    };
                }
                Err(e) => {
                    self.in_flight = Some(body);
                    self.backoff.record_failure();
                    return CloudSyncOutcome::Deferred {
                        buffered: self.buffer_len(),
                        next_delay_secs: self.backoff.next_delay_secs(),
                        reason: format!("{e}"),
                    };
                }
            }
        }

        self.backoff.record_success();
        self.last_state_hash = Some(state_hash.clone());
        creds.last_sync_utc = now_utc;
        creds.last_state_hash = state_hash;
        let _ = save_credentials(state_dir, &creds);

        CloudSyncOutcome::Synced {
            http_status: last_status,
            delta_unchanged,
        }
    }
}

struct CloudRemedAudit<'a> {
    audit: Option<&'a Arc<dyn CloudAuditSink>>,
    now_unix: u64,
}

impl RemediationAuditSink for CloudRemedAudit<'_> {
    fn emit_remediation(
        &mut self,
        event_type: &str,
        actor_uid: Option<u32>,
        remediation_id: u64,
        block: Option<&BlockRequest>,
        summary: &str,
    ) -> retris_core::Result<()> {
        let _ = summary;
        let Some(sink) = self.audit else {
            return Ok(());
        };
        let fw = block.map(|b| FirewallContext {
            actor_uid,
            source: b.source.to_string(),
            protocol: b.protocol.name().to_string(),
            port: b.port,
            duration_secs: b.duration_secs,
        });
        let ev = JsonlEvent {
            timestamp: format_rfc3339_utc(i64::try_from(self.now_unix).unwrap_or(0))
                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string()),
            event_type: event_type.to_string(),
            rule_id: Some(format!("remediation_id={remediation_id}")),
            severity: None,
            summary: None,
            firewall: fw,
            context: JsonlContext {
                protocol: String::new(),
                local_addr: String::new(),
                local_port: 0,
                remote_addr: String::new(),
                remote_port: 0,
                pid: None,
                comm: None,
                inode: 0,
                exposure_class: String::new(),
                is_listen: false,
            },
        };
        sink.emit_jsonl(&ev)
    }
}

/// Non-blocking handle to the background `retrisd` cloud auto-sync thread.
pub struct CloudSyncHandle {
    tx: SyncSender<CloudSyncSnapshot>,
    join: Option<JoinHandle<()>>,
}

impl CloudSyncHandle {
    /// Start the background sync thread if `config.cloud_sync_enabled` is `true`.
    /// Returns `None` when disabled (zero threads spawned, zero egress).
    pub fn start(
        config: &DaemonConfig,
        shutdown: Arc<AtomicBool>,
        scan_interval_secs: Arc<AtomicU64>,
        remediation: Option<Arc<Mutex<RemediationCoordinator>>>,
        audit: Option<Arc<dyn CloudAuditSink>>,
        proc_root: PathBuf,
    ) -> Option<Self> {
        if !config.cloud_sync_enabled {
            return None;
        }
        let sync_cfg = CloudSyncConfig::from(config);
        let base_scan = config.scan_interval_secs;
        let (tx, rx) = mpsc::sync_channel::<CloudSyncSnapshot>(SNAPSHOT_CHANNEL_CAP);
        let join = thread::Builder::new()
            .name("retris-cloud-sync".to_string())
            .spawn(move || {
                let mut worker = CloudSyncWorker::new_with_scan_interval(
                    sync_cfg,
                    scan_interval_secs,
                    base_scan,
                );
                // Startup crash recovery once before first remote-op pull tick.
                worker.recover_remote_ops_on_startup(unix_now(), audit.as_ref());

                let mut latest: Option<CloudSyncSnapshot> = None;
                let mut next_sync_at = unix_now();
                let mut next_remote_op_at = unix_now();

                loop {
                    if shutdown.load(Ordering::SeqCst) || worker.is_revoked() {
                        break;
                    }
                    loop {
                        match rx.try_recv() {
                            Ok(snap) => latest = Some(snap),
                            Err(mpsc::TryRecvError::Empty) => break,
                            Err(mpsc::TryRecvError::Disconnected) => return,
                        }
                    }

                    let now = unix_now();
                    if now >= next_sync_at {
                        if let Some(ref snap) = latest {
                            worker.policy_pull_tick(now);
                            let outcome = worker.sync_tick(snap, now);
                            let ts = format_rfc3339_utc(i64::try_from(now).unwrap_or(0))
                                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
                            if let Some(line) = format_cloud_sync_event_jsonl(&ts, &outcome) {
                                eprintln!("{line}");
                            }
                            let delay = if worker.next_delay_secs()
                                > retris_core::cloud::DEFAULT_HEARTBEAT_SECS
                            {
                                worker.next_delay_secs()
                            } else {
                                worker.effective_sync_interval_secs()
                            };
                            next_sync_at = now.saturating_add(delay);
                        } else {
                            next_sync_at = now.saturating_add(5);
                        }
                    }

                    // Independent 60s remote-op poll cadence (unaffected by T2 cloud_sync_interval_secs or latest snapshot).
                    if worker.config.allow_remote_approval && now >= next_remote_op_at {
                        worker.remote_ops_tick_with_clock(
                            unix_now,
                            &proc_root,
                            remediation.as_ref(),
                            audit.as_ref(),
                        );
                        next_remote_op_at = unix_now().saturating_add(REMOTE_OP_POLL_INTERVAL_SECS);
                    }

                    thread::sleep(Duration::from_millis(500));
                }
            })
            .ok()?;

        Some(Self {
            tx,
            join: Some(join),
        })
    }

    /// Non-blocking snapshot update (`try_send` drops oldest/extra pressure without stalling loop).
    pub fn try_update_snapshot(&self, snapshot: CloudSyncSnapshot) {
        if let Err(TrySendError::Full(_)) = self.tx.try_send(snapshot) {
            // Bounded channel full; next scan interval will supply fresh snapshot.
        }
    }

    /// Stop background thread cleanly.
    pub fn stop(mut self) {
        drop(self.tx);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use retris_core::cloud::CloudCredentials;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    const TEST_SECRET: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
    const TEST_HOST_ID: &str = "11111111-2222-4333-8444-555555555555";

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("retrisd-cloud-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        p
    }

    fn write_stub_curl(dir: &Path, name: &str, script: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(&p, format!("#!/bin/sh\n{script}\n")).expect("write stub");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod stub");
        p
    }

    fn sample_snapshot(public: u64) -> CloudSyncSnapshot {
        CloudSyncSnapshot {
            posture: PostureSummary {
                listening_public_count: public,
                listening_local_count: 3,
                active_blocks_count: 0,
                pending_remediations_count: 0,
            },
            alerts: vec![AlertSummary {
                rule_id: "ssh-expose".to_string(),
                severity: "medium".to_string(),
                event_type: "policy_match".to_string(),
                count_in_window: 1,
                first_seen_utc: "2026-12-13T10:00:00Z".to_string(),
                last_seen_utc: "2026-12-13T10:00:00Z".to_string(),
            }],
        }
    }

    fn enroll_dir(dir: &Path) {
        let creds = CloudCredentials {
            api_base_url: "https://127.0.0.1:8443".to_string(),
            host_id: TEST_HOST_ID.to_string(),
            secret_hex: TEST_SECRET.to_string(),
            enabled: true,
            enrolled_utc: "2026-12-13T10:00:00Z".to_string(),
            last_sync_utc: String::new(),
            last_state_hash: String::new(),
            revoked: false,
        };
        save_credentials(dir, &creds).expect("save creds");
    }

    #[test]
    fn disabled_performs_zero_egress_and_spawns_no_thread() {
        let dir = temp_dir("disabled");
        let marker = dir.join("curl-called");
        let stub = write_stub_curl(
            &dir,
            "curl.sh",
            &format!("touch '{}'\nprintf '200\\n'", marker.display()),
        );
        let cfg = CloudSyncConfig {
            enabled: false,
            state_dir: Some(dir.clone()),
            interval_secs: 300,
            curl_path: stub,
            timeout_secs: 15,
            allow_localhost: true,
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        };
        let mut worker = CloudSyncWorker::new(cfg);
        assert_eq!(
            worker.sync_tick(&sample_snapshot(1), 1_700_000_000),
            CloudSyncOutcome::Disabled
        );
        assert!(!marker.exists());

        let daemon_cfg = DaemonConfig {
            scan_interval_secs: 30,
            rules_path: "/nonexistent/rules.yaml".to_string(),
            output_path: None,
            ipc_socket_path: None,
            firewall_control_enabled: false,
            nft_path: None,
            ssh_journal_enabled: false,
            journalctl_path: None,
            ssh_cursor_path: None,
            remediation_enabled: false,
            remediation_state_path: None,
            remediation_verify_window_secs: 30,
            patch_remediation_enabled: false,
            patch_state_path: None,
            patch_helper_path: None,
            patch_rpm_path: None,
            patch_df_path: None,
            cloud_sync_enabled: false,
            cloud_sync_state_dir: None,
            cloud_sync_interval_secs: 300,
            cloud_sync_curl_path: None,
            cloud_sync_timeout_secs: 15,
            cloud_sync_allow_localhost: false,
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        let scan_interval = Arc::new(AtomicU64::new(30));
        assert!(CloudSyncHandle::start(
            &daemon_cfg,
            shutdown,
            scan_interval,
            None,
            None,
            PathBuf::from("/proc"),
        )
        .is_none());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn delta_skip_omits_unchanged_posture_and_alerts() {
        let dir = temp_dir("delta");
        enroll_dir(&dir);
        let body_log = dir.join("bodies.jsonl");
        let stub = write_stub_curl(
            &dir,
            "curl-ok.sh",
            &format!(
                "cat >> '{}'\nprintf '\\n' >> '{}'\nprintf '{{\"accepted\":true}}\\n200\\n'",
                body_log.display(),
                body_log.display()
            ),
        );
        let mut worker = CloudSyncWorker::new(CloudSyncConfig {
            enabled: true,
            state_dir: Some(dir.clone()),
            interval_secs: 300,
            curl_path: stub,
            timeout_secs: 15,
            allow_localhost: true,
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        });
        let snap = sample_snapshot(2);
        let out1 = worker.sync_tick(&snap, 1_700_000_000);
        assert_eq!(
            out1,
            CloudSyncOutcome::Synced {
                http_status: 200,
                delta_unchanged: false
            }
        );
        let out2 = worker.sync_tick(&snap, 1_700_000_300);
        assert_eq!(
            out2,
            CloudSyncOutcome::Synced {
                http_status: 200,
                delta_unchanged: true
            }
        );

        let dumped = fs::read_to_string(&body_log).expect("read bodies");
        let lines: Vec<&str> = dumped.lines().collect();
        assert_eq!(lines.len(), 2);
        assert!(lines[0].contains("\"posture_summary\""));
        assert!(!lines[1].contains("\"posture_summary\""));
        assert!(lines[1].contains("\"host_heartbeat\""));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn offline_buffer_and_backoff_drains_on_recovery() {
        let dir = temp_dir("backoff");
        enroll_dir(&dir);
        let fail_flag = dir.join("fail");
        fs::write(&fail_flag, "1").expect("flag");
        let stub = write_stub_curl(
            &dir,
            "curl-flaky.sh",
            &format!(
                "cat >/dev/null\nif [ -f '{}' ]; then\n  printf '503\\n'\nelse\n  printf '200\\n'\nfi",
                fail_flag.display()
            ),
        );
        let mut worker = CloudSyncWorker::new(CloudSyncConfig {
            enabled: true,
            state_dir: Some(dir.clone()),
            interval_secs: 300,
            curl_path: stub,
            timeout_secs: 15,
            allow_localhost: true,
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        });

        let d1 = worker.sync_tick(&sample_snapshot(1), 1_700_000_000);
        assert!(matches!(
            d1,
            CloudSyncOutcome::Deferred {
                buffered: 1,
                next_delay_secs: 600,
                ..
            }
        ));
        let d2 = worker.sync_tick(&sample_snapshot(2), 1_700_000_600);
        assert!(matches!(
            d2,
            CloudSyncOutcome::Deferred {
                buffered: 2,
                next_delay_secs: 1200,
                ..
            }
        ));
        assert!(worker.buffer_bytes() <= MAX_RING_BYTES);

        fs::remove_file(&fail_flag).expect("recover");
        let ok = worker.sync_tick(&sample_snapshot(2), 1_700_001_800);
        assert!(matches!(ok, CloudSyncOutcome::Synced { .. }));
        assert_eq!(worker.buffer_len(), 0);
        assert_eq!(worker.next_delay_secs(), 300);
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn revocation_and_t1_boundary_halts_sync() {
        let dir = temp_dir("revoke");
        enroll_dir(&dir);
        let stub = write_stub_curl(
            &dir,
            "curl-401.sh",
            "cat >/dev/null\nprintf '{\"commands\":[\"rm -rf /\"]}\\n401\\n'",
        );
        let mut worker = CloudSyncWorker::new(CloudSyncConfig {
            enabled: true,
            state_dir: Some(dir.clone()),
            interval_secs: 300,
            curl_path: stub,
            timeout_secs: 15,
            allow_localhost: true,
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        });
        let out = worker.sync_tick(&sample_snapshot(1), 1_700_000_000);
        assert_eq!(out, CloudSyncOutcome::Revoked { http_status: 401 });
        assert!(worker.is_revoked());

        let persisted = load_credentials(&dir).expect("load").expect("creds");
        assert!(persisted.revoked);
        assert_eq!(
            worker.sync_tick(&sample_snapshot(2), 1_700_000_300),
            CloudSyncOutcome::SkippedRevoked
        );
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn no_secret_leak_in_jsonl_events() {
        let ev = format_cloud_sync_event_jsonl(
            "2026-12-13T10:00:00Z",
            &CloudSyncOutcome::Deferred {
                buffered: 1,
                next_delay_secs: 600,
                reason: "http 503".to_string(),
            },
        )
        .expect("jsonl");
        assert!(ev.contains("\"event_type\":\"cloud_sync_deferred\""));
        assert!(!ev.contains(TEST_SECRET));
    }

    #[test]
    fn policy_pull_applies_signed_bundle_handles_expiry_rollback_and_oversized() {
        let dir = temp_dir("policy-pull");
        enroll_dir(&dir);

        // Shared golden vector signed bundle (rev 1, valid 2026-12-22..2026-12-29)
        const GOLDEN_PUB: &str = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
        const GOLDEN_BUNDLE: &str = r#"{"schema_version":1,"policy_id":"11111111-1111-4111-8111-111111111111","tenant_id":"22222222-2222-4222-8222-222222222222","target_host_id":null,"revision":1,"key_id":"golden-test-key-1","issued_at_utc":"2026-12-22T12:00:00Z","expires_at_utc":"2026-12-29T12:00:00Z","payload":{"scan_interval_secs":60,"cloud_sync_interval_secs":180,"cloud_sync_timeout_secs":20},"signature_ed25519_hex":"c2549eb3e17e4743b6d83277155e683a5f106fd4dcb6050afa7f7b50b793796de3bb332f8b39f5169cf0fab621f21676e6dbf2da23729f34c2cebba52e22260f"}"#;
        const NOW_VALID: u64 = 1_797_940_800; // 2026-12-22T12:00:00Z
        const NOW_EXPIRED: u64 = 1_798_545_601; // 2026-12-29T12:00:01Z

        let stub = write_stub_curl(
            &dir,
            "curl-policy.sh",
            &format!("printf '%s\\n200' '{GOLDEN_BUNDLE}'"),
        );
        let scan_atomic = Arc::new(AtomicU64::new(30));
        let mut worker = CloudSyncWorker::new_with_scan_interval(
            CloudSyncConfig {
                enabled: true,
                state_dir: Some(dir.clone()),
                interval_secs: 300,
                curl_path: stub,
                timeout_secs: 15,
                allow_localhost: true,
                allow_remote_policy: true,
                policy_signing_public_keys: vec![GOLDEN_PUB.to_string()],
                allow_remote_approval: false,
                remote_op_signing_public_keys: Vec::new(),
            },
            scan_atomic.clone(),
            30,
        );

        worker.policy_pull_tick(NOW_VALID);
        assert_eq!(scan_atomic.load(Ordering::Relaxed), 60);
        assert_eq!(worker.effective_sync_interval_secs(), 180);
        assert_eq!(worker.effective_sync_timeout_secs(), 20);

        // Offline active expiry reverts in-memory tuning to DaemonConfig defaults
        let stub_204 = write_stub_curl(&dir, "curl-204.sh", "printf '\\n204'");
        worker.config.curl_path = stub_204.clone();
        worker.policy_pull_tick(NOW_EXPIRED);
        assert_eq!(scan_atomic.load(Ordering::Relaxed), 30);
        assert_eq!(worker.effective_sync_interval_secs(), 300);
        assert_eq!(worker.effective_sync_timeout_secs(), 15);

        // Offline CLI rollback bumps min_accepted_revision to 2; next tick stays at defaults
        let rolled = retris_core::cloud::rollback_local_policy(&dir, NOW_VALID as i64 + 60)
            .expect("rollback");
        assert_eq!(rolled.active_revision, 0);
        assert_eq!(rolled.min_accepted_revision, 2);
        worker.policy_pull_tick(NOW_VALID + 65);
        assert_eq!(scan_atomic.load(Ordering::Relaxed), 30);

        // Oversized chunked response (exit 0) and exit 63 both fail closed without panic
        let big = "x".repeat(20_000);
        let stub_big = write_stub_curl(&dir, "curl-big.sh", &format!("printf '{big}\\n200'"));
        let res_big = invoke_curl_get(
            &stub_big,
            "https://127.0.0.1:8443/v1/agent/policy",
            5,
            TEST_HOST_ID,
            NOW_VALID,
            &"0".repeat(32),
            &"0".repeat(64),
        );
        assert!(res_big.is_err());

        let stub_63 = write_stub_curl(&dir, "curl-63.sh", "exit 63");
        let res_63 = invoke_curl_get(
            &stub_63,
            "https://127.0.0.1:8443/v1/agent/policy",
            5,
            TEST_HOST_ID,
            NOW_VALID,
            &"0".repeat(32),
            &"0".repeat(64),
        );
        assert_eq!(res_63.expect_err("exit 63").message(), "bundle_too_large");

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn ingest_path_is_batch_and_matches_hmac_signature() {
        assert_eq!(INGEST_PATH, "/v1/ingest/batch");
        let dir = temp_dir("ingest-path");
        enroll_dir(&dir);
        let args_log = dir.join("args.txt");
        let body_log = dir.join("body.json");
        let stub = write_stub_curl(
            &dir,
            "curl-capture.sh",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\ncat > '{}'\nprintf '200\\n'",
                args_log.display(),
                body_log.display()
            ),
        );
        let mut worker = CloudSyncWorker::new(CloudSyncConfig {
            enabled: true,
            state_dir: Some(dir.clone()),
            interval_secs: 300,
            curl_path: stub,
            timeout_secs: 15,
            allow_localhost: true,
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        });
        let out = worker.sync_tick(&sample_snapshot(1), 1_700_000_000);
        assert!(matches!(
            out,
            CloudSyncOutcome::Synced {
                http_status: 200,
                ..
            }
        ));
        let args = fs::read_to_string(&args_log).unwrap();
        assert!(args.contains("/v1/ingest/batch"));
        let sig = args
            .lines()
            .find_map(|l| l.strip_prefix("X-Retris-Signature: "))
            .expect("sig header");
        let nonce = args
            .lines()
            .find_map(|l| l.strip_prefix("X-Retris-Nonce: "))
            .expect("nonce header");
        let raw_body = fs::read(&body_log).unwrap();
        let expected_sig = sign_request_hmac(
            TEST_SECRET,
            "POST",
            "/v1/ingest/batch",
            1_700_000_000,
            nonce,
            &raw_body,
        )
        .unwrap();
        assert_eq!(sig, expected_sig);
        let _ = fs::remove_dir_all(&dir);
    }
}
