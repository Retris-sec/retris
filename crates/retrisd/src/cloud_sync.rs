//! Opt-in background cloud auto-sync worker for `retrisd` (TASK-026).
//!
//! Runs on a dedicated non-blocking background `std::thread` when
//! `DaemonConfig::cloud_sync_enabled` is `true`, reusing `retris_core::cloud`
//! (`0` new external Cargo crates) under T1 read-only boundaries (`D-021-06`).

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, SyncSender, TrySendError};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use retris_core::cloud::transport::{
    generate_nonce_hex, invoke_curl_post, read_os_release, read_uptime_secs, DEFAULT_CURL_PATH,
};
use retris_core::cloud::{
    compute_state_hash, encode_ingest_batch, load_credentials, save_credentials, sign_request_hmac,
    AlertSummary, BackoffState, HostHeartbeat, IngestBatch, PostureSummary, SyncRingBuffer,
    CLOUD_SCHEMA_VERSION, MAX_RING_BATCHES, MAX_RING_BYTES,
};
use retris_core::vuln::sync::{format_rfc3339_utc, validate_source_url};
use retris_core::{DaemonConfig, VERSION};

const INGEST_PATH: &str = "/v1/ingest";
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

/// Stateful worker managing delta-skip hashing, bounded ring buffer, and backoff.
#[derive(Debug)]
pub struct CloudSyncWorker {
    config: CloudSyncConfig,
    buffer: SyncRingBuffer,
    in_flight: Option<String>,
    backoff: BackoffState,
    last_state_hash: Option<String>,
}

impl CloudSyncWorker {
    /// Construct a new worker from [`CloudSyncConfig`].
    pub fn new(config: CloudSyncConfig) -> Self {
        Self {
            config,
            buffer: SyncRingBuffer::new(MAX_RING_BYTES, MAX_RING_BATCHES),
            in_flight: None,
            backoff: BackoffState::default(),
            last_state_hash: None,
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
                self.config.timeout_secs,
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

/// Non-blocking handle to the background `retrisd` cloud auto-sync thread.
pub struct CloudSyncHandle {
    tx: SyncSender<CloudSyncSnapshot>,
    join: Option<JoinHandle<()>>,
}

impl CloudSyncHandle {
    /// Start the background sync thread if `config.cloud_sync_enabled` is `true`.
    /// Returns `None` when disabled (zero threads spawned, zero egress).
    pub fn start(config: &DaemonConfig, shutdown: Arc<AtomicBool>) -> Option<Self> {
        if !config.cloud_sync_enabled {
            return None;
        }
        let sync_cfg = CloudSyncConfig::from(config);
        let (tx, rx) = mpsc::sync_channel::<CloudSyncSnapshot>(SNAPSHOT_CHANNEL_CAP);
        let join = thread::Builder::new()
            .name("retris-cloud-sync".to_string())
            .spawn(move || {
                let mut worker = CloudSyncWorker::new(sync_cfg);
                let mut latest: Option<CloudSyncSnapshot> = None;
                let mut next_sync_at = unix_now();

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
                            let outcome = worker.sync_tick(snap, now);
                            let ts = format_rfc3339_utc(i64::try_from(now).unwrap_or(0))
                                .unwrap_or_else(|_| "1970-01-01T00:00:00Z".to_string());
                            if let Some(line) = format_cloud_sync_event_jsonl(&ts, &outcome) {
                                eprintln!("{line}");
                            }
                            next_sync_at = now.saturating_add(worker.next_delay_secs());
                        } else {
                            next_sync_at = now.saturating_add(5);
                        }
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
        };
        let shutdown = Arc::new(AtomicBool::new(false));
        assert!(CloudSyncHandle::start(&daemon_cfg, shutdown).is_none());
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
}
