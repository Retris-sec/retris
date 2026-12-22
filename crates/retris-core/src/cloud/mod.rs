//! Opt-in filtered cloud sync client primitives (TASK-023 / ADR-006).
//!
//! Pure-Rust std-only implementation (zero new external Cargo crates):
//! - [`hmac`]: RFC 2104 HMAC-SHA256 request signing over [`crate::vuln::sha256`].
//! - [`schema`]: Strict 4-schema allowlist JSON encoder (`<= 256 KiB` cap).
//! - [`buffer`]: Bounded `<= 4 MiB` / `<= 500` batch ring buffer and backoff.
//! - [`store`]: Class A (`0700`/`0600`) credential store (`enabled: false` default).
//! - [`transport`]: Shared fixed-argv `/usr/bin/curl` POST & host metadata helpers.

pub mod buffer;
pub mod hmac;
pub mod policy;
pub mod remote_ops;
pub mod schema;
pub mod store;
pub mod transport;

pub use buffer::{
    BackoffState, SyncRingBuffer, DEFAULT_HEARTBEAT_SECS, MAX_BACKOFF_SECS, MAX_RING_BATCHES,
    MAX_RING_BYTES,
};
pub use hmac::{canonical_sign_payload, hmac_sha256_bytes, sign_request_hmac};
pub use policy::{
    apply_verified_policy, build_policy_signing_message, canonical_payload_json,
    compute_bundle_hash_sha256, compute_payload_sha256, load_effective_policy, load_policy_state,
    parse_strict_lowercase_hex_32, parse_strict_lowercase_hex_64, parse_strict_lowercase_uuid,
    parse_strict_lowercase_uuid_v4, parse_strict_utc_secs, render_policy_state_json,
    rollback_local_policy, validate_policy_signing_public_keys, verify_policy_bundle,
    EffectivePolicy, PolicyApplyOutcome, PolicyPayloadV1, PolicyState, SignedPolicyBundleV1,
    MAX_POLICY_BUNDLE_BYTES, MAX_POLICY_SIGNING_KEYS, POLICY_FUTURE_SKEW_SECS,
    POLICY_SCHEMA_VERSION, POLICY_TTL_MAX_SECS,
};
pub use remote_ops::{
    build_remote_op_signing_message, canonical_targets_json, canonical_targets_sha256,
    claim_verified_remote_op, complete_claimed_remote_op, compute_remote_op_envelope_hash_sha256,
    is_reserved_block_ipv4, is_safe_printable_text, is_valid_strict_evr, load_remote_ops_state,
    lookup_rollback_target, mark_report_synced, parse_canonical_ipv4,
    parse_strict_lowercase_hex_16, recover_interrupted_claims, render_remote_ops_status_json,
    render_remote_ops_status_text, sanitize_remote_summary, snapshot_unsynced_reports,
    snapshot_unsynced_reports_after, validate_remote_op_signing_public_keys,
    verify_remote_op_envelope, ClaimOutcome, RemoteExecOutcome, RemoteOpLocalRecord,
    RemoteOpPayloadV1, RemoteOpStatus, RemoteOpsState, RemotePatchTarget, SignedRemoteOpV1,
    VerifiedRemoteOp, MAX_REMOTE_BLOCK_DURATION_SECS, MAX_REMOTE_OP_ENVELOPE_BYTES,
    MAX_REMOTE_OP_RECORDS, MAX_REMOTE_OP_SIGNING_KEYS, MAX_REMOTE_OP_STATE_BYTES,
    MIN_REMOTE_BLOCK_DURATION_SECS, REMOTE_OP_FUTURE_SKEW_SECS, REMOTE_OP_MAX_SUMMARY_CHARS,
    REMOTE_OP_MAX_TTL_SECS, REMOTE_OP_SCHEMA_VERSION,
};
pub use schema::{
    compute_state_hash, encode_ingest_batch, validate_uuid, AlertSummary, HostHeartbeat,
    IngestBatch, PostureSummary, VulnSummary, CLOUD_SCHEMA_VERSION, MAX_INGEST_BYTES,
};
pub use store::{
    load_credentials, render_status_json, render_status_text, save_credentials, CloudCredentials,
    DEFAULT_CLOUD_SYNC_ENABLED,
};
pub use transport::{
    generate_nonce_hex, invoke_curl_get, invoke_curl_post, invoke_curl_post_bounded,
    read_os_release, read_uptime_secs, CurlGetResponse, DEFAULT_CURL_PATH,
};
