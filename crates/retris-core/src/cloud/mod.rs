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
pub mod schema;
pub mod store;
pub mod transport;

pub use buffer::{
    BackoffState, SyncRingBuffer, DEFAULT_HEARTBEAT_SECS, MAX_BACKOFF_SECS, MAX_RING_BATCHES,
    MAX_RING_BYTES,
};
pub use hmac::{canonical_sign_payload, hmac_sha256_bytes, sign_request_hmac};
pub use schema::{
    compute_state_hash, encode_ingest_batch, validate_uuid, AlertSummary, HostHeartbeat,
    IngestBatch, PostureSummary, VulnSummary, CLOUD_SCHEMA_VERSION, MAX_INGEST_BYTES,
};
pub use store::{
    load_credentials, render_status_json, render_status_text, save_credentials, CloudCredentials,
    DEFAULT_CLOUD_SYNC_ENABLED,
};
pub use transport::{
    generate_nonce_hex, invoke_curl_post, read_os_release, read_uptime_secs, DEFAULT_CURL_PATH,
};
