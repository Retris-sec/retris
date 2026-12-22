//! `retrisd` library surface (TASK-013).
//!
//! The daemon binary lives in `main.rs`; this library target exists so
//! the SSH journal poll loop, its bounded parser, its event types, and
//! the cursor store can be exercised by integration tests in
//! `tests/` — a binary-only crate cannot be imported by an integration
//! test. Nothing here is a public product API: the modules implement
//! the daemon's TASK-013 behaviour and the binary is their only
//! consumer in production.

pub mod cloud_sync;
pub mod cursor_store;
pub mod remediation;
pub mod ssh_journal;
pub mod ssh_journal_events;
pub mod ssh_journal_parser;

pub use cloud_sync::{
    format_cloud_sync_event_jsonl, CloudAuditSink, CloudSyncConfig, CloudSyncHandle,
    CloudSyncOutcome, CloudSyncSnapshot, CloudSyncWorker,
};
pub use cursor_store::{CursorLoad, CursorStore, CURSOR_FILE_MODE, CURSOR_MAX_BYTES};
pub use ssh_journal::{
    poll_argv, probe_argv, seed_argv, AuditSink, PollOutcome, SourceState, SshJournalConfig,
    SshJournalMonitor, DEFAULT_MAX_AUTH_EVENTS_PER_POLL, JOURNALCTL_TIMEOUT, MAX_POLL_OUTPUT_BYTES,
    PROD_JOURNALCTL_PATH,
};
pub use ssh_journal_events::{ResultClass, SshContext, SshEvent};
pub use ssh_journal_parser::{classify_message, parse_line, LineKind};
