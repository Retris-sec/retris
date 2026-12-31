//! `retrisd` — Retris daemon binary.
//!
//! Continuous monitoring daemon: scans /proc/net tables for listening
//! and outbound connections, evaluates policy rules, emits JSONL events.
//!
//! Usage:
//!   retrisd --config /etc/retris/config.yaml
//!   retrisd --config /etc/retris/config.yaml --output /var/log/retris/events.jsonl
//!
//! Failure reporting follows the TASK-003 contract: `main` collects
//! the arguments and calls `run`, which parses them and loads config.
//! Errors are reported with `error: {err}` on stderr, and the numeric
//! exit code from the error is translated to `ExitCode` at the single
//! exit point in `main`.

use std::env;
use std::fs::File;
use std::io::Write;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use retris_core::{
    BlockRequest, ConnectionEntry, ConnectionTracker, DaemonConfig, Delta, Error, FirewallContext,
    JsonlContext, JsonlEvent, PolicyEngine, Result, ScanResult, ScanSummary, MAX_SCAN_OUTPUT_BYTES,
};
use retrisd::cloud_sync::{CloudAuditSink, CloudSyncHandle, CloudSyncSnapshot};
use retrisd::remediation::{RemediationAuditSink, RemediationCoordinator};
use retrisd::ssh_journal::{
    AuditSink, PollOutcome, SshJournalConfig, SshJournalMonitor, PROD_JOURNALCTL_PATH,
};

mod ipc;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match run(&args) {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            report(&err);
            ExitCode::from(err.exit_code())
        }
    }
}

fn run(args: &[String]) -> Result<()> {
    let config = parse_args(args)?;
    let config = load_config(&config)?;
    let engine = retris_core::PolicyEngine::from_file(&config.rules_path)?;

    // Determine output destination. Append mode (never truncate) so a
    // restart preserves JSONL history; external rotation owns lifetime.
    // Mode 0600 on creation: events carry pid/comm/inode inventory.
    let output = match config.output_path {
        Some(ref path) => {
            let mut opts = std::fs::OpenOptions::new();
            opts.append(true).create(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            Output::File(
                opts.open(path)
                    .map_err(|_| Error::internal("cannot open output file"))?,
            )
        }
        None => Output::Stdout,
    };

    let mut output = output;
    let shared_audit = Arc::new(std::sync::Mutex::new(output.clone_shared()?));
    let remediation = if config.remediation_enabled || config.patch_remediation_enabled {
        let now = retris_core::current_timestamp_pub();
        let coord = RemediationCoordinator::open(config.clone(), now);
        if coord.was_corrupt_on_load() {
            eprintln!("warning: corrupt remediation state store quarantined");
            let mut sink = LoopRemedAudit(&mut output);
            let _ = sink.emit_remediation(
                "remediation_failed",
                None,
                0,
                None,
                "corrupt remediation state store quarantined",
            );
        }
        Some(Arc::new(std::sync::Mutex::new(coord)))
    } else {
        None
    };

    // TASK-011: privileged IPC channel. Disabled unless the
    // administrator configured a socket path (detection-only
    // deployment needs no socket and no privilege). The scan
    // loop below never calls into the IPC thread (AC3).
    if let Some(ref socket_path) = config.ipc_socket_path {
        ipc::spawn(
            &config,
            socket_path.clone(),
            shared_audit.clone(),
            remediation.clone(),
        );
    }

    // Run daemon loop with signal handling.
    // Pass unfiltered remediation.as_ref() so CloudSyncHandle supports patch-only hosts;
    // run_daemon_loop keeps scan-loop proposals/verify gated on config.remediation_enabled.
    let mut ssh_monitor = build_ssh_monitor(&config)?;
    let result = run_daemon_loop(
        &config,
        &engine,
        &mut output,
        shared_audit,
        &mut ssh_monitor,
        remediation.as_ref(),
    );
    flush_output(&mut output);

    match result {
        Ok(()) => Ok(()),
        Err(e) => Err(e),
    }
}

/// Parses CLI arguments: `--config <path>` (required), `--output <path>` (optional).
/// Pure: no I/O.
fn parse_args(args: &[String]) -> Result<Args> {
    let mut config_path: Option<String> = None;
    let mut output_path: Option<String> = None;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--config" => {
                i += 1;
                if i >= args.len() {
                    return Err(Error::usage("--config requires a value"));
                }
                config_path = Some(args[i].clone());
            }
            "--output" => {
                i += 1;
                if i >= args.len() {
                    return Err(Error::usage("--output requires a value"));
                }
                output_path = Some(args[i].clone());
            }
            _ => {
                return Err(Error::usage("unexpected argument"));
            }
        }
        i += 1;
    }

    if config_path.is_none() {
        return Err(Error::usage("--config <path> is required"));
    }

    Ok(Args {
        config_path: config_path.unwrap(),
        output_path,
    })
}

#[derive(Debug)]
struct Args {
    config_path: String,
    output_path: Option<String>,
}

/// Loads and validates a DaemonConfig from a YAML file.
fn load_config(args: &Args) -> Result<DaemonConfig> {
    let content = retris_core::yaml::read_bounded_file(
        std::path::Path::new(&args.config_path),
        retris_core::yaml::MAX_CONFIG_YAML_BYTES,
    )
    .map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => {
            Error::usage("cannot read config file")
        }
        _ => Error::internal("cannot read config file"),
    })?;

    let content =
        std::str::from_utf8(&content).map_err(|_| Error::internal("invalid config format"))?;
    let mut config: DaemonConfig = retris_core::yaml::from_yaml_slice(content.as_bytes())
        .map_err(|_| Error::usage("invalid config format"))?;

    // Override output_path from CLI if specified
    if let Some(ref out) = args.output_path {
        config.output_path = Some(out.clone());
    }

    config.validate()?;
    Ok(config)
}

/// Prints `error: {err}` to stderr.
fn report(err: &Error) {
    eprintln!("error: {err}");
}

/// Output destination for JSONL events.
pub(crate) enum Output {
    Stdout,
    File(File),
}

impl Output {
    /// A second handle to the same destination, for the IPC
    /// thread's audit writes (TASK-011). Files are duplicated
    /// with `try_clone` (shared offset, append mode); stdout is
    /// just the shared standard stream.
    pub(crate) fn clone_shared(&self) -> Result<Output> {
        match self {
            Output::Stdout => Ok(Output::Stdout),
            Output::File(f) => f
                .try_clone()
                .map(Output::File)
                .map_err(|_| Error::internal("cannot open audit output")),
        }
    }
}

/// Serializes and writes one audit event (TASK-011 fail-closed
/// ordering lives in `ipc.rs`). Audit writes never pass through
/// the per-scan output cap: a capped scan must still be able to
/// audit a privileged operation.
pub(crate) fn emit_audit(output: &mut Output, event: &JsonlEvent) -> Result<()> {
    let json = serde_json::to_string(event)
        .map_err(|_| Error::internal("cannot serialize audit event"))?;
    write_event(output, &json)
}

/// Source root for /proc scanning. Production: `/proc`.
/// Debug test seam: when RETRIS_TEST_PROC_ROOT is set, use that directory.
#[cfg(debug_assertions)]
fn source_root() -> std::path::PathBuf {
    match env::var("RETRIS_TEST_PROC_ROOT") {
        Ok(value) if !value.is_empty() => std::path::PathBuf::from(value),
        _ => std::path::PathBuf::from("/proc"),
    }
}

#[cfg(not(debug_assertions))]
fn source_root() -> std::path::PathBuf {
    std::path::PathBuf::from("/proc")
}

/// Scan interval for this run. Production: the configured interval.
/// Debug test seam: `RETRIS_TEST_SCAN_INTERVAL_MS` shortens the cycle
/// so integration tests can observe more than one poll.
fn poll_interval(config: &DaemonConfig) -> Duration {
    #[cfg(debug_assertions)]
    if let Ok(value) = env::var("RETRIS_TEST_SCAN_INTERVAL_MS") {
        if let Ok(ms) = value.parse::<u64>() {
            if ms > 0 && ms <= 3_600_000 {
                return Duration::from_millis(ms);
            }
        }
    }
    Duration::from_secs(config.scan_interval_secs)
}

/// Builds the TASK-013 SSH journal monitor when the administrator
/// enabled it. Disabled (the default) means no subprocess is ever
/// spawned and the cursor file is never touched.
fn build_ssh_monitor(config: &DaemonConfig) -> Result<Option<SshJournalMonitor>> {
    if !config.ssh_journal_enabled {
        return Ok(None);
    }
    let cursor_path = config
        .ssh_cursor_path
        .clone()
        .ok_or_else(|| Error::usage("ssh cursor path required"))?;
    let journalctl_path = config
        .journalctl_path
        .clone()
        .unwrap_or_else(|| PROD_JOURNALCTL_PATH.to_string());
    let ssh_config = SshJournalConfig::new(journalctl_path, cursor_path);
    ssh_config.validate().map_err(Error::usage)?;
    Ok(Some(SshJournalMonitor::new(ssh_config)))
}

/// Adapts the daemon's audit output to the SSH journal sink. Audit
/// writes never pass through the per-scan output cap (same rule as
/// TASK-011 audit events).
struct SshAuditSink<'a>(&'a mut Output);

impl AuditSink for SshAuditSink<'_> {
    fn write_audit_line(&mut self, line: &str) -> std::io::Result<()> {
        write_event(self.0, line).map_err(|_| std::io::Error::other("audit write failed"))
    }
}

struct LoopRemedAudit<'a>(&'a mut Output);

impl RemediationAuditSink for LoopRemedAudit<'_> {
    fn emit_remediation(
        &mut self,
        event_type: &str,
        actor_uid: Option<u32>,
        remediation_id: u64,
        block: Option<&BlockRequest>,
        summary: &str,
    ) -> Result<()> {
        let fw = block.map(|b| FirewallContext {
            actor_uid,
            source: b.source.to_string(),
            protocol: b.protocol.name().to_string(),
            port: b.port,
            duration_secs: b.duration_secs,
        });
        let _ = summary;
        let ev = JsonlEvent {
            timestamp: retris_core::iso8601_pub(retris_core::current_timestamp_pub()),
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
        emit_audit(self.0, &ev)
    }
}

struct SharedOutputAudit(Arc<std::sync::Mutex<Output>>);

impl CloudAuditSink for SharedOutputAudit {
    fn emit_jsonl(&self, event: &JsonlEvent) -> Result<()> {
        let mut out = self
            .0
            .lock()
            .map_err(|_| Error::internal("audit lock poisoned"))?;
        emit_audit(&mut out, event)
    }

    fn emit_raw_jsonl(&self, line: &str) -> Result<()> {
        let mut out = self
            .0
            .lock()
            .map_err(|_| Error::internal("audit lock poisoned"))?;
        write_event(&mut out, line)
    }
}

/// Daemon loop with periodic scanning and signal handling.
fn run_daemon_loop(
    config: &DaemonConfig,
    engine: &PolicyEngine,
    output: &mut Output,
    shared_audit: Arc<std::sync::Mutex<Output>>,
    ssh_monitor: &mut Option<SshJournalMonitor>,
    remediation: Option<&Arc<std::sync::Mutex<RemediationCoordinator>>>,
) -> Result<()> {
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();

    // Set up SIGTERM handler
    ctrlc::set_handler(move || {
        shutdown_clone.store(true, Ordering::SeqCst);
    })
    .map_err(|_| Error::internal("cannot set signal handler"))?;

    let mut prev_udp_state: std::collections::BTreeMap<u64, (u64, u64)> =
        std::collections::BTreeMap::new();
    // TASK-010: cross-scan delta. Only successful scans feed the tracker;
    // a failed scan leaves it untouched (not "everything closed").
    let mut tracker = ConnectionTracker::new();
    let rules = engine.rules();
    let opened_idx: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| !retris_core::is_counting_rule(r))
        .map(|(i, _)| i)
        .collect();
    let counting_idx: Vec<usize> = rules
        .iter()
        .enumerate()
        .filter(|(_, r)| retris_core::is_counting_rule(r))
        .map(|(i, _)| i)
        .collect();
    let mut batch_buf: Vec<u8> = Vec::new();
    let mut line_buf: Vec<u8> = Vec::new();
    let base_interval = poll_interval(config);
    let scan_remediation = remediation.filter(|_| config.remediation_enabled);
    let scan_interval_secs = Arc::new(std::sync::atomic::AtomicU64::new(config.scan_interval_secs));
    let cloud_audit: Arc<dyn CloudAuditSink> = Arc::new(SharedOutputAudit(shared_audit));
    let cloud_sync_handle = CloudSyncHandle::start(
        config,
        shutdown.clone(),
        scan_interval_secs.clone(),
        remediation.cloned(),
        Some(cloud_audit),
        source_root(),
    );

    loop {
        if shutdown.load(Ordering::SeqCst) {
            break;
        }

        let scan_start = Instant::now();

        // Scan connections and stream events in spec order (closed, opened,
        // policy_match, scan_summary) under MAX_SCAN_OUTPUT_BYTES. Scoped so
        // scan_result and delta are dropped before ssh_monitor.poll_once().
        let pending_remed_inputs: Vec<retris_core::DetectionInput> = {
            batch_buf.clear();
            let mut truncated = false;
            let mut remed_inputs: Vec<retris_core::DetectionInput> = Vec::new();
            let mut policy_alerts: Vec<(String, String)> = Vec::new();

            match retris_core::scan_connections(&source_root(), &mut prev_udp_state) {
                Ok(scan_result) => {
                    let now = retris_core::current_timestamp_pub();
                    let delta = tracker.observe(&scan_result.connections, now);
                    let ts = retris_core::iso8601_pub(now);

                    for c in &delta.closed {
                        let ev = connection_delta_event(&ts, "connection_closed", c);
                        if !append_scan_event(&ev, &mut batch_buf, &mut line_buf, &mut truncated)? {
                            break;
                        }
                    }

                    if !truncated {
                        for c in &delta.opened {
                            let ev = connection_delta_event(&ts, "connection_opened", c);
                            if !append_scan_event(
                                &ev,
                                &mut batch_buf,
                                &mut line_buf,
                                &mut truncated,
                            )? {
                                break;
                            }
                        }
                    }

                    if !truncated || scan_remediation.is_some() {
                        for group in [
                            engine.evaluate_subset(&opened_idx, &delta.opened),
                            engine.evaluate_subset(&counting_idx, &scan_result.connections),
                        ] {
                            for ev in group {
                                if !truncated {
                                    let _ = append_scan_event(
                                        &ev,
                                        &mut batch_buf,
                                        &mut line_buf,
                                        &mut truncated,
                                    )?;
                                }
                                if ev.event_type == "policy_match" {
                                    if cloud_sync_handle.is_some() && policy_alerts.len() < 64 {
                                        if let (Some(rid), Some(sev)) =
                                            (ev.rule_id.clone(), ev.severity.clone())
                                        {
                                            policy_alerts.push((rid, sev));
                                        }
                                    }
                                    if scan_remediation.is_some() {
                                        if let Some(input) = extract_remed_input(&ev) {
                                            remed_inputs.push(input);
                                        }
                                    }
                                }
                            }
                        }
                    }

                    if !truncated {
                        let summary_ev = scan_summary_event(ts, &scan_result, &delta);
                        let _ = append_scan_event(
                            &summary_ev,
                            &mut batch_buf,
                            &mut line_buf,
                            &mut truncated,
                        )?;
                    }
                    if let Some(ref handle) = cloud_sync_handle {
                        let snapshot = build_cloud_sync_snapshot(
                            &scan_result,
                            scan_remediation,
                            &policy_alerts,
                            &retris_core::iso8601_pub(now),
                        );
                        handle.try_update_snapshot(snapshot);
                    }
                }
                Err(e) => {
                    eprintln!("error: scan failed: {e}");
                }
            }

            if !batch_buf.is_empty() {
                write_batch(output, &batch_buf)?;
            }
            if truncated {
                eprintln!("warning: scan output truncated");
            }
            remed_inputs
        };

        // TASK-013: one SSH journal poll per cycle. Detection only —
        // the monitor never reaches the firewall apply path (AC3).
        // A failure is already audited by the monitor; the scan loop
        // continues either way.
        if let Some(monitor) = ssh_monitor.as_mut() {
            let mut sink = SshAuditSink(&mut *output);
            let outcome = monitor.poll_once(&mut sink);
            if matches!(
                outcome,
                PollOutcome::Unavailable | PollOutcome::AuditWriteFailed
            ) {
                eprintln!("warning: ssh journal poll incomplete");
            }
        }

        // TASK-015: propose pending_approval remediations from policy_match
        // events (never executes nft automatically) + Stage 2 async verify.
        if let Some(coord_lock) = scan_remediation {
            if let Ok(mut coord) = coord_lock.try_lock() {
                let now = retris_core::current_timestamp_pub();
                let root = source_root();
                let mut sink = LoopRemedAudit(&mut *output);
                for input in &pending_remed_inputs {
                    let _ = coord.propose_from_detection(input, 0, &root, now, &mut sink);
                }
                coord.tick_async_verify(now, &mut sink);
            }
        }

        // Sleep until next interval in chunks so shutdown is observed
        // promptly (spec: exit < 2s after SIGTERM, even with interval 3600s).
        let elapsed = scan_start.elapsed();
        let current_scan_secs = scan_interval_secs.load(Ordering::Relaxed).clamp(10, 3600);
        let interval = if current_scan_secs == config.scan_interval_secs {
            base_interval
        } else {
            Duration::from_secs(current_scan_secs)
        };
        if elapsed < interval {
            let mut remaining = interval - elapsed;
            while remaining > Duration::ZERO {
                if shutdown.load(Ordering::SeqCst) {
                    break;
                }
                let chunk = remaining.min(Duration::from_millis(100));
                std::thread::sleep(chunk);
                remaining -= chunk;
            }
        }

        if shutdown.load(Ordering::SeqCst) {
            break;
        }
    }

    if let Some(handle) = cloud_sync_handle {
        handle.stop();
    }
    Ok(())
}

fn build_cloud_sync_snapshot(
    scan: &ScanResult,
    remediation: Option<&Arc<std::sync::Mutex<RemediationCoordinator>>>,
    policy_alerts: &[(String, String)],
    now_utc: &str,
) -> CloudSyncSnapshot {
    let mut listening_public_count = 0u64;
    let mut listening_local_count = 0u64;
    for conn in &scan.connections {
        if conn.is_listen {
            match conn.exposure_class {
                retris_core::ExposureClass::Any | retris_core::ExposureClass::Public => {
                    listening_public_count += 1
                }
                retris_core::ExposureClass::Loopback | retris_core::ExposureClass::Private => {
                    listening_local_count += 1
                }
            }
        }
    }
    let (active_blocks_count, pending_remediations_count) = remediation
        .and_then(|lock| lock.try_lock().ok())
        .map(|coord| {
            let mut active = 0u64;
            let mut pending = 0u64;
            for rec in coord.records() {
                match rec.state {
                    retris_core::RemediationState::PendingApproval => pending += 1,
                    retris_core::RemediationState::Executed
                    | retris_core::RemediationState::Verified => active += 1,
                    _ => {}
                }
            }
            (active, pending)
        })
        .unwrap_or((0, 0));

    let mut alerts = Vec::new();
    for (rule_id, severity) in policy_alerts.iter().take(64) {
        alerts.push(retris_core::cloud::AlertSummary {
            rule_id: rule_id.clone(),
            severity: severity.clone(),
            event_type: "policy_match".to_string(),
            count_in_window: 1,
            first_seen_utc: now_utc.to_string(),
            last_seen_utc: now_utc.to_string(),
        });
    }
    CloudSyncSnapshot {
        posture: retris_core::cloud::PostureSummary {
            listening_public_count,
            listening_local_count,
            active_blocks_count,
            pending_remediations_count,
        },
        alerts,
    }
}

fn connection_delta_event(ts: &str, event_type: &str, c: &ConnectionEntry) -> JsonlEvent {
    JsonlEvent {
        timestamp: ts.to_string(),
        event_type: event_type.to_string(),
        rule_id: None,
        severity: None,
        summary: None,
        firewall: None,
        context: JsonlContext::from(c),
    }
}

fn scan_summary_event(ts: String, scan: &ScanResult, delta: &Delta) -> JsonlEvent {
    JsonlEvent {
        timestamp: ts,
        event_type: "scan_summary".to_string(),
        rule_id: None,
        severity: None,
        summary: Some(ScanSummary {
            connections: scan.connections.len(),
            opened: delta.opened.len(),
            closed: delta.closed.len(),
            lines_read: scan.lines_read,
            unparsed_lines: scan.unparsed_lines,
        }),
        firewall: None,
        // No connection backs a summary; use an empty listen-shaped context
        // so the wire schema stays uniform across event types.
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
    }
}

fn append_scan_event(
    event: &JsonlEvent,
    batch_buf: &mut Vec<u8>,
    line_buf: &mut Vec<u8>,
    truncated: &mut bool,
) -> Result<bool> {
    if *truncated {
        return Ok(false);
    }
    line_buf.clear();
    serde_json::to_writer(&mut *line_buf, event)
        .map_err(|_| Error::internal("cannot serialize event"))?;
    line_buf.push(b'\n');
    if batch_buf.len() + line_buf.len() > MAX_SCAN_OUTPUT_BYTES {
        *truncated = true;
        return Ok(false);
    }
    batch_buf.extend_from_slice(line_buf);
    Ok(true)
}

fn extract_remed_input(event: &JsonlEvent) -> Option<retris_core::DetectionInput> {
    let remote_addr = event
        .context
        .remote_addr
        .parse::<std::net::Ipv4Addr>()
        .ok()?;
    let protocol = retris_core::BlockProtocol::parse(&event.context.protocol).ok()?;
    let port = if event.context.remote_port > 0 {
        event.context.remote_port
    } else {
        event.context.local_port
    };
    if port == 0 {
        return None;
    }
    Some(retris_core::DetectionInput::PolicyAlert {
        rule_id: event.rule_id.clone().unwrap_or_default(),
        severity: event
            .severity
            .clone()
            .unwrap_or_else(|| "medium".to_string()),
        remote_addr,
        protocol,
        remote_port: port,
    })
}

/// Writes a pre-serialized JSONL batch in one syscall/lock.
fn write_batch(output: &mut Output, bytes: &[u8]) -> Result<()> {
    match output {
        Output::Stdout => {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(bytes)
                .map_err(|_| Error::internal("cannot write to stdout"))?;
            stdout
                .flush()
                .map_err(|_| Error::internal("cannot flush stdout"))?;
        }
        Output::File(file) => {
            file.write_all(bytes)
                .map_err(|_| Error::internal("cannot write to file"))?;
        }
    }
    Ok(())
}

/// Writes one JSON line (event + `\n`) in a single `write_all`.
/// File output is unbuffered (direct syscall per event) so SIGTERM
/// loses nothing; stdout is locked once and flushed per event.
fn write_event(output: &mut Output, json: &str) -> Result<()> {
    let mut line = Vec::with_capacity(json.len() + 1);
    line.extend_from_slice(json.as_bytes());
    line.push(b'\n');
    match output {
        Output::Stdout => {
            let mut stdout = std::io::stdout().lock();
            stdout
                .write_all(&line)
                .map_err(|_| Error::internal("cannot write to stdout"))?;
            stdout
                .flush()
                .map_err(|_| Error::internal("cannot flush stdout"))?;
        }
        Output::File(file) => {
            file.write_all(&line)
                .map_err(|_| Error::internal("cannot write to file"))?;
        }
    }
    Ok(())
}

/// Flushes any buffered output.
fn flush_output(output: &mut Output) {
    match output {
        Output::Stdout => {
            let _ = std::io::stdout().lock().flush();
        }
        Output::File(file) => {
            let _ = file.flush();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use retris_core::ErrorKind;

    #[test]
    fn parse_no_arguments_is_usage_error() {
        let err = parse_args(&[]).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Usage);
        assert!(err.message().contains("--config"));
    }

    #[test]
    fn parse_config_only() {
        let args = vec![
            "--config".to_string(),
            "/etc/retris/config.yaml".to_string(),
        ];
        let result = parse_args(&args).unwrap();
        assert_eq!(result.config_path, "/etc/retris/config.yaml");
        assert!(result.output_path.is_none());
    }

    #[test]
    fn parse_config_and_output() {
        let args = vec![
            "--config".to_string(),
            "/etc/retris/config.yaml".to_string(),
            "--output".to_string(),
            "/var/log/events.jsonl".to_string(),
        ];
        let result = parse_args(&args).unwrap();
        assert_eq!(result.config_path, "/etc/retris/config.yaml");
        assert_eq!(
            result.output_path,
            Some("/var/log/events.jsonl".to_string())
        );
    }

    #[test]
    fn parse_unknown_flag_is_usage_error() {
        let args = vec!["--bogus".to_string()];
        let err = parse_args(&args).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Usage);
    }

    #[test]
    fn parse_missing_value_is_usage_error() {
        let args = vec!["--config".to_string()];
        let err = parse_args(&args).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Usage);
        assert!(err.message().contains("requires a value"));
    }
}
