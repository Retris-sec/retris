//! Continuous monitoring daemon core (TASK-009).
//!
//! Pure, std-only (plus serde/serde-saphyr) scanning and policy evaluation.
//! No I/O: the caller (retrisd) supplies config, runs the loop, handles signals.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::time::{SystemTime, UNIX_EPOCH};

use crate::error::{Error, Result};
use crate::exposure::{
    exposure_class, parse_local_address, sanitise_comm, ExposureClass, OwnerPair, SocketEntry,
    SocketProtocol, MAX_FDS_EXAMINED, MAX_PROCESSES_SCANNED, MAX_PROC_NET_LINE_BYTES,
    MAX_SOCKET_ENTRIES, MAX_SOCKET_TABLE_LINES,
};
use serde::{Deserialize, Serialize};

/// Maximum tracked connections (TASK-010 LRU window cap). The value
/// matches `MAX_SOCKET_ENTRIES`; eviction is silent (no `connection_closed`
/// event) so an over-cap scan never emits an event storm.
pub const MAX_TRACKED_CONNECTIONS: usize = 10_000;
/// Per-scan output byte cap (1 MiB). Events exceeding this are dropped
/// with one stderr warning; valid prefix is preserved.
pub const MAX_SCAN_OUTPUT_BYTES: usize = 1_048_576;
/// Default scan interval seconds.
pub const DEFAULT_SCAN_INTERVAL_SECS: u64 = 30;
/// Minimum scan interval seconds.
pub const MIN_SCAN_INTERVAL_SECS: u64 = 10;
/// Maximum scan interval seconds.
pub const MAX_SCAN_INTERVAL_SECS: u64 = 3600;
/// Default cloud auto-sync interval seconds (TASK-026, D-021-05).
pub const DEFAULT_CLOUD_SYNC_INTERVAL_SECS: u64 = 300;
/// Minimum cloud auto-sync interval seconds.
pub const MIN_CLOUD_SYNC_INTERVAL_SECS: u64 = 60;
/// Maximum cloud auto-sync interval seconds.
pub const MAX_CLOUD_SYNC_INTERVAL_SECS: u64 = 3600;
/// Default cloud sync HTTP timeout seconds.
pub const DEFAULT_CLOUD_SYNC_TIMEOUT_SECS: u64 = 15;
/// Minimum cloud sync HTTP timeout seconds.
pub const MIN_CLOUD_SYNC_TIMEOUT_SECS: u64 = 1;
/// Maximum cloud sync HTTP timeout seconds.
pub const MAX_CLOUD_SYNC_TIMEOUT_SECS: u64 = 60;

/// Daemon configuration (parsed from YAML).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct DaemonConfig {
    /// Scan interval in seconds (10–3600).
    #[serde(default = "default_scan_interval")]
    pub scan_interval_secs: u64,
    /// Path to rules YAML file.
    pub rules_path: String,
    /// Optional output file path (stdout if None).
    #[serde(default)]
    pub output_path: Option<String>,
    /// Unix socket for operator firewall operations (TASK-011).
    /// Unset (default) disables the privileged IPC channel:
    /// detection-only mode, no socket is created.
    #[serde(default)]
    pub ipc_socket_path: Option<String>,
    /// Administrator opt-in for firewall apply/remove (TASK-011
    /// policy, D13-011). Default false: every privileged request
    /// is denied and audited. Set out of band by the administrator;
    /// the daemon never writes config.
    #[serde(default)]
    pub firewall_control_enabled: bool,
    /// Absolute nft binary path (TASK-011). Default
    /// `/usr/sbin/nft`; PATH is never consulted. Tests inject a
    /// fake-harness stub path.
    #[serde(default)]
    pub nft_path: Option<String>,
    /// Enables the SSH journal poll loop (TASK-013). Default false:
    /// detection-only deployments opt in, and no subprocess is spawned
    /// unless the administrator asks for it.
    #[serde(default)]
    pub ssh_journal_enabled: bool,
    /// Absolute `journalctl` path for the SSH journal poll (TASK-013).
    /// Default `/usr/bin/journalctl`; PATH is never consulted. Tests
    /// inject a fake-journalctl stub path.
    #[serde(default)]
    pub journalctl_path: Option<String>,
    /// Daemon-owned SSH journal cursor file (TASK-013). Required when
    /// `ssh_journal_enabled` is true.
    #[serde(default)]
    pub ssh_cursor_path: Option<String>,
    /// Administrator opt-in for TASK-015 remediation IPC operations.
    /// Default false: all remediation requests are denied and audited.
    #[serde(default)]
    pub remediation_enabled: bool,
    /// Daemon-owned Class A Remediation State Store path (TASK-015).
    /// Required when `remediation_enabled` is true.
    #[serde(default)]
    pub remediation_state_path: Option<String>,
    /// Async background observation window in seconds (TASK-015 D-015-05,
    /// bounded `5..=120`, default `30`).
    #[serde(default = "default_remediation_verify_window")]
    pub remediation_verify_window_secs: u64,
    /// Administrator opt-in for TASK-020 `PackagePatch` remediation.
    /// Default false, independent of `remediation_enabled`.
    #[serde(default)]
    pub patch_remediation_enabled: bool,
    /// Class A patch state store path (TASK-020). Required when
    /// `patch_remediation_enabled` is true.
    #[serde(default)]
    pub patch_state_path: Option<String>,
    /// `retris-patch-helper` path (default `/usr/libexec/retris-patch-helper`).
    #[serde(default)]
    pub patch_helper_path: Option<String>,
    /// `rpm` path for unprivileged read-only queries (default `/usr/bin/rpm`).
    #[serde(default)]
    pub patch_rpm_path: Option<String>,
    /// `df` path for the free-space precheck (default `/usr/bin/df`).
    #[serde(default)]
    pub patch_df_path: Option<String>,
    /// Opt-in background cloud sync loop (TASK-026). Default false: zero egress.
    #[serde(default)]
    pub cloud_sync_enabled: bool,
    /// Class A directory holding `cloud-sync.state` (TASK-026). Required when `cloud_sync_enabled` is true.
    #[serde(default)]
    pub cloud_sync_state_dir: Option<String>,
    /// Cloud sync interval in seconds (60–3600, default 300).
    #[serde(default = "default_cloud_sync_interval")]
    pub cloud_sync_interval_secs: u64,
    /// Absolute `curl` binary path (default `/usr/bin/curl`; PATH is never consulted).
    #[serde(default)]
    pub cloud_sync_curl_path: Option<String>,
    /// Cloud sync HTTP timeout in seconds (1–60, default 15).
    #[serde(default = "default_cloud_sync_timeout")]
    pub cloud_sync_timeout_secs: u64,
    /// Allow `http://localhost` / loopback endpoints for local testing only (default false).
    #[serde(default)]
    pub cloud_sync_allow_localhost: bool,
    /// Opt-in pull-only signed T2 fleet policy (TASK-039). Default false: zero policy pulls.
    #[serde(default)]
    pub allow_remote_policy: bool,
    /// Out-of-band pinned lowercase 64-char hex Ed25519 verifying keys (1..=4 when enabled).
    #[serde(default)]
    pub policy_signing_public_keys: Vec<String>,
    /// Opt-in pull-only signed T3/T4 remote approvals (TASK-040). Default false: zero remote-op pulls.
    #[serde(default)]
    pub allow_remote_approval: bool,
    /// Out-of-band pinned lowercase 64-char hex Ed25519 verifying keys for T3/T4 (1..=4 when enabled; disjoint from T2).
    #[serde(default)]
    pub remote_op_signing_public_keys: Vec<String>,
}

fn default_scan_interval() -> u64 {
    DEFAULT_SCAN_INTERVAL_SECS
}

fn default_remediation_verify_window() -> u64 {
    30
}

fn default_cloud_sync_interval() -> u64 {
    DEFAULT_CLOUD_SYNC_INTERVAL_SECS
}

fn default_cloud_sync_timeout() -> u64 {
    DEFAULT_CLOUD_SYNC_TIMEOUT_SECS
}

impl DaemonConfig {
    /// Validates the config. Returns usage error if invalid.
    pub fn validate(&self) -> Result<()> {
        if self.scan_interval_secs < MIN_SCAN_INTERVAL_SECS
            || self.scan_interval_secs > MAX_SCAN_INTERVAL_SECS
        {
            return Err(Error::usage("interval out of range"));
        }
        if self.rules_path.is_empty() {
            return Err(Error::usage("rules path required"));
        }
        if self.ssh_journal_enabled && self.ssh_cursor_path.is_none() {
            return Err(Error::usage("ssh cursor path required"));
        }
        if self.remediation_enabled && self.remediation_state_path.is_none() {
            return Err(Error::usage("remediation state path required"));
        }
        if self.patch_remediation_enabled && self.patch_state_path.is_none() {
            return Err(Error::usage("patch state path required"));
        }
        if !(5..=120).contains(&self.remediation_verify_window_secs) {
            return Err(Error::usage("remediation verify window out of range"));
        }
        if self.cloud_sync_enabled
            && self
                .cloud_sync_state_dir
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
        {
            return Err(Error::usage("cloud sync state dir required"));
        }
        if !(MIN_CLOUD_SYNC_INTERVAL_SECS..=MAX_CLOUD_SYNC_INTERVAL_SECS)
            .contains(&self.cloud_sync_interval_secs)
        {
            return Err(Error::usage("cloud sync interval out of range"));
        }
        if !(MIN_CLOUD_SYNC_TIMEOUT_SECS..=MAX_CLOUD_SYNC_TIMEOUT_SECS)
            .contains(&self.cloud_sync_timeout_secs)
        {
            return Err(Error::usage("cloud sync timeout out of range"));
        }
        if self.allow_remote_policy {
            if !self.cloud_sync_enabled {
                return Err(Error::usage(
                    "allow_remote_policy requires cloud_sync_enabled",
                ));
            }
            if self.cloud_sync_state_dir.is_none() {
                return Err(Error::usage(
                    "allow_remote_policy requires cloud_sync_state_dir",
                ));
            }
            crate::cloud::validate_policy_signing_public_keys(&self.policy_signing_public_keys)?;
        }
        if self.allow_remote_approval {
            if !self.cloud_sync_enabled {
                return Err(Error::usage(
                    "allow_remote_approval requires cloud_sync_enabled",
                ));
            }
            if self
                .cloud_sync_state_dir
                .as_deref()
                .map(str::trim)
                .unwrap_or("")
                .is_empty()
            {
                return Err(Error::usage(
                    "allow_remote_approval requires cloud_sync_state_dir",
                ));
            }
            crate::cloud::validate_remote_op_signing_public_keys(
                &self.remote_op_signing_public_keys,
            )?;
            // Case-insensitive disjointness check catches uppercase T2 duplicates even when allow_remote_policy is false.
            for ro_key in &self.remote_op_signing_public_keys {
                let ro_trimmed = ro_key.trim();
                for pol_key in &self.policy_signing_public_keys {
                    if ro_trimmed.eq_ignore_ascii_case(pol_key.trim()) {
                        return Err(Error::usage(
                            "remote_op_signing_public_keys must be disjoint from policy_signing_public_keys",
                        ));
                    }
                }
            }
        }
        Ok(())
    }
}

/// A policy rule (parsed from YAML).
#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct PolicyRule {
    /// Unique rule identifier.
    pub id: String,
    /// Human-readable description.
    pub description: String,
    /// Match criteria (YAML key: "match").
    #[serde(rename = "match")]
    pub match_: PolicyMatch,
    /// Severity: "low" | "medium" | "high" | "critical".
    pub severity: String,
    /// Tags for categorization.
    #[serde(default)]
    pub tags: Vec<String>,
}

/// Match criteria for a policy rule.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum PolicyMatch {
    /// Match a listening socket.
    Listen(ListenMatch),
    /// Match an outbound connection.
    Outbound(OutboundMatch),
}

/// Criteria for matching a listening socket.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct ListenMatch {
    /// Protocols to match (default: all).
    #[serde(default)]
    pub protocol: Vec<String>,
    /// Specific local port to match.
    #[serde(default)]
    pub local_port: Option<u16>,
    /// Local port range [min, max] inclusive.
    #[serde(default)]
    pub local_port_range: Option<[u16; 2]>,
    /// Exposure class to match: "any" | "loopback" | "private" | "public".
    #[serde(default)]
    pub exposure_class: Option<String>,
    /// Owner to match: "known" | "unknown".
    #[serde(default)]
    pub owner: Option<String>,
}

/// Criteria for matching an outbound connection.
#[derive(Debug, Clone, Deserialize, Serialize, Default)]
pub struct OutboundMatch {
    /// Protocols to match (default: all).
    #[serde(default)]
    pub protocol: Vec<String>,
    /// Specific remote port(s) to match.
    #[serde(default)]
    pub remote_port: Vec<u16>,
    /// Minimum number of connections to same destination in window.
    #[serde(default)]
    pub min_connections: Option<usize>,
    /// Time window in seconds for connection counting.
    #[serde(default)]
    pub window_seconds: Option<u64>,
    /// Maximum unique destinations allowed (for beacon detection).
    #[serde(default)]
    pub unique_destinations: Option<usize>,
}

/// A connection entry (listening or outbound) with owner info.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectionEntry {
    /// Socket protocol.
    pub protocol: SocketProtocol,
    /// Local address.
    pub local_addr: IpAddr,
    /// Local port.
    pub local_port: u16,
    /// Remote address (0.0.0.0/:: for listening).
    pub remote_addr: IpAddr,
    /// Remote port (0 for listening).
    pub remote_port: u16,
    /// TCP state (for outbound: ESTABLISHED = 01).
    pub state: String,
    /// Socket inode.
    pub inode: u64,
    /// Owning process ID (None if unknown).
    pub pid: Option<u32>,
    /// Owning process name (None if unknown).
    pub comm: Option<String>,
    /// Exposure class of local address.
    pub exposure_class: ExposureClass,
    /// Whether this is a listening socket.
    pub is_listen: bool,
    /// Scan timestamp (Unix epoch seconds).
    pub timestamp: u64,
    /// tx_queue (for UDP heuristic).
    pub tx_queue: u64,
    /// rx_queue (for UDP heuristic).
    pub rx_queue: u64,
}

impl ConnectionEntry {
    /// Creates a ConnectionEntry from a SocketEntry and owner info.
    pub fn from_listen(entry: &SocketEntry, pid: Option<u32>, comm: Option<String>) -> Self {
        let exp_class = exposure_class(&entry.local);
        let remote_addr: IpAddr = match entry.local {
            IpAddr::V4(_) => "0.0.0.0".parse().unwrap(),
            IpAddr::V6(_) => "::".parse().unwrap(),
        };
        ConnectionEntry {
            protocol: entry.protocol,
            local_addr: entry.local,
            local_port: entry.port,
            remote_addr,
            remote_port: 0,
            state: "0A".to_string(), // LISTEN
            inode: entry.inode,
            pid,
            comm,
            exposure_class: exp_class,
            is_listen: true,
            timestamp: current_timestamp(),
            tx_queue: 0,
            rx_queue: 0,
        }
    }

    /// Creates a ConnectionEntry from an outbound TCP line.
    #[allow(clippy::too_many_arguments)]
    pub fn from_outbound_tcp(
        protocol: SocketProtocol,
        local_addr: IpAddr,
        local_port: u16,
        remote_addr: IpAddr,
        remote_port: u16,
        state: &str,
        inode: u64,
        pid: Option<u32>,
        comm: Option<String>,
        tx_queue: u64,
        rx_queue: u64,
    ) -> Self {
        let exp_class = exposure_class(&local_addr);
        ConnectionEntry {
            protocol,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state: state.to_string(),
            inode,
            pid,
            comm,
            exposure_class: exp_class,
            is_listen: false,
            timestamp: current_timestamp(),
            tx_queue,
            rx_queue,
        }
    }

    /// Creates a ConnectionEntry from an active UDP line.
    #[allow(clippy::too_many_arguments)]
    pub fn from_active_udp(
        protocol: SocketProtocol,
        local_addr: IpAddr,
        local_port: u16,
        remote_addr: IpAddr,
        remote_port: u16,
        inode: u64,
        pid: Option<u32>,
        comm: Option<String>,
        tx_queue: u64,
        rx_queue: u64,
    ) -> Self {
        let exp_class = exposure_class(&local_addr);
        ConnectionEntry {
            protocol,
            local_addr,
            local_port,
            remote_addr,
            remote_port,
            state: "ACTIVE".to_string(),
            inode,
            pid,
            comm,
            exposure_class: exp_class,
            is_listen: false,
            timestamp: current_timestamp(),
            tx_queue,
            rx_queue,
        }
    }
}

/// Result of a single scan pass.
#[derive(Debug, Clone)]
pub struct ScanResult {
    /// All connection entries found in this scan.
    pub connections: Vec<ConnectionEntry>,
    /// Total lines read across four tables.
    pub lines_read: u64,
    /// Unparsed socket lines.
    pub unparsed_lines: u64,
}

/// Per-scan counters carried by `scan_summary` events (TASK-010, spec Q2).
/// Additive field: older JSON consumers ignore it.
#[derive(Debug, Clone, Serialize)]
pub struct ScanSummary {
    /// Total connections seen in this scan.
    pub connections: usize,
    /// Connections newly opened this scan.
    pub opened: usize,
    /// Connections closed since the previous scan.
    pub closed: usize,
    /// Socket-table lines read this scan.
    pub lines_read: u64,
    /// Unparsed socket lines this scan.
    pub unparsed_lines: u64,
}

/// A JSONL event emitted by the policy engine.
#[derive(Debug, Clone, Serialize)]
pub struct JsonlEvent {
    /// ISO 8601 timestamp.
    pub timestamp: String,
    /// Event type: "policy_match" | "connection_opened" | "connection_closed"
    /// | "scan_summary".
    pub event_type: String,
    /// Rule ID that matched (for policy_match).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule_id: Option<String>,
    /// Severity for policy_match.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub severity: Option<String>,
    /// Per-scan counters (scan_summary only, TASK-010 Q2).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub summary: Option<ScanSummary>,
    /// Firewall block parameters (TASK-011 audit events only).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub firewall: Option<FirewallContext>,
    /// Context from the connection entry. Skipped when all fields are
    /// default/empty (used by scan_summary to save output cap).
    #[serde(skip_serializing_if = "is_empty_context")]
    pub context: JsonlContext,
}

/// Returns true if context has only default/empty values (scan_summary case).
fn is_empty_context(c: &JsonlContext) -> bool {
    c.protocol.is_empty()
        && c.local_addr.is_empty()
        && c.remote_addr.is_empty()
        && c.pid.is_none()
        && c.comm.is_none()
        && c.inode == 0
        && c.exposure_class.is_empty()
}

/// Firewall parameters carried by TASK-011 audit events
/// (`firewall_applied`, `firewall_removed`, `firewall_expired`,
/// `firewall_failed`, plus the `<event>_intent` records the
/// fail-closed ordering writes before exec). Additive field:
/// older JSON consumers ignore it.
#[derive(Debug, Clone, Serialize)]
pub struct FirewallContext {
    /// Authenticated caller UID (from SO_PEERCRED, never the
    /// caller's claim). `None` for daemon-initiated reap events.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub actor_uid: Option<u32>,
    /// Blocked source IPv4 address.
    pub source: String,
    /// Transport protocol: `tcp` or `udp`.
    pub protocol: String,
    /// Blocked destination port.
    pub port: u16,
    /// Kernel element timeout in seconds (0 for remove/denied).
    pub duration_secs: u64,
}

/// Context object for JSONL output.
#[derive(Debug, Clone, Serialize)]
pub struct JsonlContext {
    pub protocol: String,
    pub local_addr: String,
    pub local_port: u16,
    pub remote_addr: String,
    pub remote_port: u16,
    pub pid: Option<u32>,
    pub comm: Option<String>,
    pub inode: u64,
    pub exposure_class: String,
    pub is_listen: bool,
}

impl From<&ConnectionEntry> for JsonlContext {
    fn from(entry: &ConnectionEntry) -> Self {
        JsonlContext {
            protocol: entry.protocol.as_str().to_string(),
            local_addr: entry.local_addr.to_string(),
            local_port: entry.local_port,
            remote_addr: entry.remote_addr.to_string(),
            remote_port: entry.remote_port,
            pid: entry.pid,
            comm: entry.comm.clone(),
            inode: entry.inode,
            exposure_class: entry.exposure_class.as_str().to_string(),
            is_listen: entry.is_listen,
        }
    }
}

/// Policy engine: evaluates rules against connection entries.
#[derive(Debug)]
pub struct PolicyEngine {
    rules: Vec<PolicyRule>,
}

impl PolicyEngine {
    /// Creates a new policy engine from a list of rules.
    pub fn new(rules: Vec<PolicyRule>) -> Result<Self> {
        // Validate severity values
        for rule in &rules {
            match rule.severity.as_str() {
                "low" | "medium" | "high" | "critical" => {}
                _ => return Err(Error::usage("invalid severity")),
            }
        }
        Ok(PolicyEngine { rules })
    }

    /// Loads rules from a YAML file.
    pub fn from_file(path: &str) -> Result<Self> {
        let content = crate::yaml::read_bounded_file(
            std::path::Path::new(path),
            crate::yaml::MAX_CONFIG_YAML_BYTES,
        )
        .map_err(|e| match e.kind() {
            std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied => {
                Error::usage("cannot read rules file")
            }
            _ => Error::internal("cannot read rules file"),
        })?;
        let content =
            std::str::from_utf8(&content).map_err(|_| Error::internal("invalid rules format"))?;
        let rules: Vec<PolicyRule> = crate::yaml::from_yaml_slice(content.as_bytes())
            .map_err(|_| Error::usage("invalid rules format"))?;
        Self::new(rules)
    }

    /// Read-only view of the loaded rules (TASK-010: the daemon partitions
    /// evaluation input by rule kind without mutating engine semantics).
    pub fn rules(&self) -> &[PolicyRule] {
        &self.rules
    }

    /// Evaluates all rules against the given connections and returns matching events.
    pub fn evaluate(&self, connections: &[ConnectionEntry]) -> Vec<JsonlEvent> {
        let mut events = Vec::new();
        let now = current_timestamp_iso();

        for rule in &self.rules {
            let matches = self.match_rule(rule, connections);
            for conn in matches {
                events.push(policy_match_event(rule, &conn, &now));
            }
        }
        events
    }

    /// Evaluates only the rules in `subset` (indices into [`Self::rules`])
    /// over `connections`, preserving rule order. Used by the daemon
    /// (TASK-010 Q1) to feed opened-only rules a narrower input while
    /// counting rules keep receiving the full connection set — the engine
    /// itself stays unchanged.
    pub fn evaluate_subset(
        &self,
        subset: &[usize],
        connections: &[ConnectionEntry],
    ) -> Vec<JsonlEvent> {
        let mut events = Vec::new();
        let now = current_timestamp_iso();
        for &idx in subset {
            let rule = &self.rules[idx];
            for conn in self.match_rule(rule, connections) {
                events.push(policy_match_event(rule, &conn, &now));
            }
        }
        events
    }

    /// Matches a single rule against all connections.
    fn match_rule(
        &self,
        rule: &PolicyRule,
        connections: &[ConnectionEntry],
    ) -> Vec<ConnectionEntry> {
        match &rule.match_ {
            PolicyMatch::Listen(m) => self.match_listen(m, connections),
            PolicyMatch::Outbound(m) => self.match_outbound(m, connections),
        }
    }

    /// Matches a ListenMatch against connections.
    fn match_listen(
        &self,
        m: &ListenMatch,
        connections: &[ConnectionEntry],
    ) -> Vec<ConnectionEntry> {
        connections
            .iter()
            .filter(|c| {
                if !c.is_listen {
                    return false;
                }
                // Protocol filter
                if !m.protocol.is_empty() && !m.protocol.iter().any(|p| p == c.protocol.as_str()) {
                    return false;
                }
                // Local port exact match
                if let Some(port) = m.local_port {
                    if c.local_port != port {
                        return false;
                    }
                }
                // Local port range
                if let Some(range) = m.local_port_range {
                    if c.local_port < range[0] || c.local_port > range[1] {
                        return false;
                    }
                }
                // Exposure class
                if let Some(ref exp) = m.exposure_class {
                    if c.exposure_class.as_str() != exp {
                        return false;
                    }
                }
                // Owner
                if let Some(ref owner) = m.owner {
                    let is_known = c.pid.is_some();
                    match owner.as_str() {
                        "known" if !is_known => return false,
                        "unknown" if is_known => return false,
                        _ => {}
                    }
                }
                true
            })
            .cloned()
            .collect()
    }

    /// Matches an OutboundMatch against connections.
    fn match_outbound(
        &self,
        m: &OutboundMatch,
        connections: &[ConnectionEntry],
    ) -> Vec<ConnectionEntry> {
        let candidates: Vec<ConnectionEntry> = connections
            .iter()
            .filter(|c| {
                if c.is_listen {
                    return false;
                }
                // Protocol filter
                if !m.protocol.is_empty() && !m.protocol.iter().any(|p| p == c.protocol.as_str()) {
                    return false;
                }
                // Remote port filter
                if !m.remote_port.is_empty() && !m.remote_port.contains(&c.remote_port) {
                    return false;
                }
                true
            })
            .cloned()
            .collect();

        // If no aggregation criteria, return all candidates
        if m.min_connections.is_none()
            && m.window_seconds.is_none()
            && m.unique_destinations.is_none()
        {
            return candidates;
        }

        // Group by remote address
        let mut by_remote: BTreeMap<IpAddr, Vec<ConnectionEntry>> = BTreeMap::new();
        for c in candidates {
            by_remote.entry(c.remote_addr).or_default().push(c);
        }

        let mut results = Vec::new();
        let window_secs = m.window_seconds.unwrap_or(300);
        let cutoff = current_timestamp().saturating_sub(window_secs);
        let min_conns = m.min_connections.unwrap_or(1);
        let max_unique = m.unique_destinations.unwrap_or(usize::MAX);

        for (_remote_addr, conns) in by_remote {
            // Filter by time window
            let recent: Vec<_> = conns
                .into_iter()
                .filter(|c| c.timestamp >= cutoff)
                .collect();
            if recent.len() < min_conns {
                continue;
            }
            // Check unique destinations constraint
            let unique_dests: BTreeSet<IpAddr> = recent.iter().map(|c| c.remote_addr).collect();
            if unique_dests.len() > max_unique {
                continue;
            }
            results.extend(recent);
        }
        results
    }
}

fn policy_match_event(rule: &PolicyRule, conn: &ConnectionEntry, now: &str) -> JsonlEvent {
    JsonlEvent {
        timestamp: now.to_string(),
        event_type: "policy_match".to_string(),
        rule_id: Some(rule.id.clone()),
        severity: Some(rule.severity.clone()),
        summary: None,
        firewall: None,
        context: JsonlContext::from(conn),
    }
}

/// Whether an outbound rule counts connections over a window (TASK-010 Q1):
/// such rules must see the full current set every scan; all other rules
/// only fire on newly opened connections.
pub fn is_counting_rule(rule: &PolicyRule) -> bool {
    matches!(
        &rule.match_,
        PolicyMatch::Outbound(m)
            if m.min_connections.is_some()
                || m.window_seconds.is_some()
                || m.unique_destinations.is_some()
    )
}

/// Current Unix time in seconds. Public so the daemon can feed the same
/// clock to [`ConnectionTracker`] that scan entries carry.
pub fn current_timestamp_pub() -> u64 {
    current_timestamp()
}

/// ISO-8601 UTC timestamp for `secs` (public for the daemon's delta and
/// summary events; same converter policy events use).
pub fn iso8601_pub(secs: u64) -> String {
    iso8601(secs)
}

/// Cross-scan connection identity (TASK-010): the 5-tuple plus inode.
/// Inode belongs to the key because the kernel recycles inodes; without it
/// two different sockets would merge into one tracked connection. Derived
/// `Ord` orders by protocol, local then remote address/port, then inode —
/// the deterministic emit order required by the spec.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct ConnectionKey {
    protocol: SocketProtocol,
    local_addr: IpAddr,
    local_port: u16,
    remote_addr: IpAddr,
    remote_port: u16,
    inode: u64,
}

impl From<&ConnectionEntry> for ConnectionKey {
    fn from(c: &ConnectionEntry) -> Self {
        ConnectionKey {
            protocol: c.protocol,
            local_addr: c.local_addr,
            local_port: c.local_port,
            remote_addr: c.remote_addr,
            remote_port: c.remote_port,
            inode: c.inode,
        }
    }
}

/// Delta between the previous scan and the current one: connections that
/// appeared (`opened`) and connections that vanished (`closed`, carrying
/// their last-seen snapshot). Both lists are ascending by connection key.
#[derive(Debug, Clone, Default)]
pub struct Delta {
    pub opened: Vec<ConnectionEntry>,
    pub closed: Vec<ConnectionEntry>,
}

/// Pure cross-scan connection tracker (TASK-010, spec §Semantics).
/// No I/O: the caller feeds each successful scan's connections and emits
/// the returned delta. A failed scan must not call `observe` at all —
/// that is how "scan failure" stays distinct from "everything closed".
pub struct ConnectionTracker {
    /// Key -> (last-seen entry snapshot, last-seen scan time, last-seen scan generation).
    tracked: BTreeMap<ConnectionKey, (ConnectionEntry, u64, u64)>,
    scan_gen: u64,
}

impl ConnectionTracker {
    pub fn new() -> Self {
        ConnectionTracker {
            tracked: BTreeMap::new(),
            scan_gen: 0,
        }
    }

    /// Number of currently tracked connections (≤ [`MAX_TRACKED_CONNECTIONS`]).
    pub fn len(&self) -> usize {
        self.tracked.len()
    }

    pub fn is_empty(&self) -> bool {
        self.tracked.is_empty()
    }

    /// Folds one successful scan into the tracker and returns its delta.
    ///
    /// Keys absent from `scan` are removed and reported in `closed` —
    /// unless they were evicted by the LRU cap in an earlier step of this
    /// same call (eviction is silent). Entries still over the cap after
    /// the scan are evicted by oldest `last_seen`, tie-break ascending key.
    pub fn observe(&mut self, scan: &[ConnectionEntry], now: u64) -> Delta {
        let mut delta = Delta::default();
        self.scan_gen = self.scan_gen.wrapping_add(1);
        if self.scan_gen == 0 {
            self.scan_gen = 1;
        }
        let gen = self.scan_gen;
        // New keys collected here; sorted and pushed to `opened` after the loop
        // in key order, so opened is sorted regardless of scan input order.
        let mut opened_keys: Vec<ConnectionKey> = Vec::new();

        for entry in scan {
            let key = ConnectionKey::from(entry);
            match self.tracked.get_mut(&key) {
                Some((snapshot, last_seen, last_gen)) => {
                    if *last_gen == gen {
                        continue; // duplicate key within one scan: first wins
                    }
                    *snapshot = entry.clone();
                    *last_seen = now;
                    *last_gen = gen;
                }
                None => {
                    self.tracked.insert(key, (entry.clone(), now, gen));
                    opened_keys.push(key);
                }
            }
        }
        // LRU cap FIRST (silent): evict by oldest last_seen (tie-break key
        // asc) before computing closed/opened, so an evicted key can never
        // surface as a spurious `closed` in this scan.
        if self.tracked.len() > MAX_TRACKED_CONNECTIONS {
            let mut by_age: Vec<(u64, ConnectionKey)> = self
                .tracked
                .iter()
                .map(|(k, (_, seen, _))| (*seen, *k))
                .collect();
            by_age.sort();
            let excess = self.tracked.len() - MAX_TRACKED_CONNECTIONS;
            for (_, key) in by_age.into_iter().take(excess) {
                self.tracked.remove(&key);
            }
        }

        // Closed: keys tracked before this scan but absent now and not
        // evicted above. BTreeMap iteration is ascending key order, so
        // `closed` comes out sorted.
        let gone: Vec<ConnectionKey> = self
            .tracked
            .iter()
            .filter(|(_, (_, _, last_gen))| *last_gen != gen)
            .map(|(k, _)| *k)
            .collect();
        for key in gone {
            if let Some((snapshot, _, _)) = self.tracked.remove(&key) {
                delta.closed.push(snapshot);
            }
        }

        // Materialise `opened` from the live map (entries evicted above in
        // this same call must not appear), ascending by key.
        opened_keys.sort_unstable();
        for key in &opened_keys {
            if let Some((snapshot, _, _)) = self.tracked.get(key) {
                delta.opened.push(snapshot.clone());
            }
        }

        delta
    }
}

impl Default for ConnectionTracker {
    fn default() -> Self {
        Self::new()
    }
}

/// Scans the four /proc/net tables for listening and outbound connections.
pub fn scan_connections(
    source_root: &std::path::Path,
    prev_udp_state: &mut BTreeMap<u64, (u64, u64)>, // inode -> (tx_queue, rx_queue)
) -> Result<ScanResult> {
    use std::collections::BTreeSet;
    use std::fs::File;
    use std::io::{BufRead, BufReader};

    let mut connections = Vec::new();
    let mut lines_read: u64 = 0;
    let mut unparsed_lines: u64 = 0;
    let mut kept_entries: Vec<SocketEntry> = Vec::new();
    let mut kept_inodes: BTreeSet<u64> = BTreeSet::new();

    // First pass: collect all entries (listening + outbound TCP + UDP)
    let mut all_entries: Vec<(SocketProtocol, String)> = Vec::new();
    for (file, protocol) in [
        ("net/tcp", SocketProtocol::Tcp),
        ("net/tcp6", SocketProtocol::Tcp6),
        ("net/udp", SocketProtocol::Udp),
        ("net/udp6", SocketProtocol::Udp6),
    ] {
        let path = source_root.join(file);
        let file =
            File::open(&path).map_err(|_| Error::internal("cannot read socket inventory"))?;
        let mut reader = BufReader::new(file);
        // Skip header
        let _ = reader.read_line(&mut String::new());
        loop {
            let mut line = String::new();
            let n = reader
                .read_line(&mut line)
                .map_err(|_| Error::internal("cannot read socket inventory"))?;
            if n == 0 {
                break;
            }
            lines_read += 1;
            if lines_read > MAX_SOCKET_TABLE_LINES {
                return Err(crate::exposure::limits_error());
            }
            line = line.trim_end().to_string();
            if line.is_empty() {
                continue;
            }
            all_entries.push((protocol, line));
        }
    }

    // Parse all entries
    // TCP ESTABLISHED: full tuple for ConnectionEntry
    #[allow(clippy::type_complexity)]
    let mut tcp_established: Vec<(SocketProtocol, IpAddr, u16, IpAddr, u16, u64, u64, u64)> =
        Vec::new();
    // UDP active: protocol, entry, tx_queue, rx_queue
    let mut udp_entries: Vec<(SocketProtocol, SocketEntry, u64, u64)> = Vec::new();

    for (protocol, line) in all_entries {
        if line.len() > MAX_PROC_NET_LINE_BYTES {
            unparsed_lines += 1;
            continue;
        }
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() < 10 {
            unparsed_lines += 1;
            continue;
        }

        // Parse local address
        let (local_addr, local_port) = match parse_local_address(protocol, fields[1]) {
            Some(v) => v,
            None => {
                unparsed_lines += 1;
                continue;
            }
        };

        // Parse remote address (field 3)
        let (remote_addr, remote_port) = match parse_local_address(protocol, fields[2]) {
            Some(v) => v,
            None => {
                unparsed_lines += 1;
                continue;
            }
        };

        // Parse state (field 4)
        let state = fields[3].to_string();

        // Parse tx_queue:rx_queue (field 5)
        let (tx_queue, rx_queue) = parse_tx_rx_queue(fields[4]);

        // Parse inode (field 10)
        let inode = match parse_u64_decimal(fields[9]) {
            Some(v) => v,
            None => {
                unparsed_lines += 1;
                continue;
            }
        };

        // Check caps
        if kept_inodes.len() >= MAX_SOCKET_ENTRIES {
            return Err(crate::exposure::limits_error());
        }

        match protocol {
            SocketProtocol::Tcp | SocketProtocol::Tcp6 => {
                // Listening (state 0A)
                if state == "0A" {
                    let entry = SocketEntry {
                        protocol,
                        local: local_addr,
                        port: local_port,
                        inode,
                    };
                    if kept_inodes.insert(inode) {
                        kept_entries.push(entry);
                    }
                }
                // Established (state 01)
                else if state == "01" {
                    tcp_established.push((
                        protocol,
                        local_addr,
                        local_port,
                        remote_addr,
                        remote_port,
                        inode,
                        tx_queue,
                        rx_queue,
                    ));
                }
            }
            SocketProtocol::Udp | SocketProtocol::Udp6 => {
                // UDP: check if active (tx/rx changed from previous scan)
                let prev = prev_udp_state.get(&inode).copied();
                let is_active = prev
                    .is_some_and(|(prev_tx, prev_rx)| tx_queue != prev_tx || rx_queue != prev_rx);
                prev_udp_state.insert(inode, (tx_queue, rx_queue));
                if is_active {
                    udp_entries.push((
                        protocol,
                        SocketEntry {
                            protocol,
                            local: local_addr,
                            port: local_port,
                            inode,
                        },
                        tx_queue,
                        rx_queue,
                    ));
                }
                // Also count as kept entry for owner resolution
                if kept_inodes.insert(inode) {
                    kept_entries.push(SocketEntry {
                        protocol,
                        local: local_addr,
                        port: local_port,
                        inode,
                    });
                }
            }
        }
    }

    // Prune UDP inodes absent from this scan (dead sockets). Without this
    // the caller's map grows without bound in a long-running daemon.
    // `kept_inodes` holds every inode kept this scan (listen + UDP).
    prev_udp_state.retain(|inode, _| kept_inodes.contains(inode));

    // Extend the owner scan to outbound TCP inodes too (TASK-010): the
    // daemon previously emitted outbound entries with unknown owners,
    // because only kept (listen+UDP) inodes were resolved. The owner scan
    // itself is capped independently (MAX_PROCESSES_SCANNED etc.).
    let mut owner_entries: Vec<SocketEntry> = kept_entries.clone();
    for e in &tcp_established {
        owner_entries.push(SocketEntry {
            protocol: e.0,
            local: e.1,
            port: e.2,
            inode: e.5,
        });
    }
    // Scan owners for kept entries plus outbound TCP inodes.
    let owner_resolution = scan_owners(source_root, &owner_entries)?;
    // Build a map for quick lookup: inode -> (pid, comm)
    let mut owner_map: BTreeMap<u64, (Option<u32>, Option<String>)> = BTreeMap::new();
    for pair in &owner_resolution.pairs {
        owner_map.insert(pair.inode, (Some(pair.pid), Some(pair.comm.clone())));
    }
    for inode in &owner_resolution.unknown {
        owner_map.insert(*inode, (None, None));
    }

    // Build ConnectionEntry for listening sockets
    for entry in &kept_entries {
        let (pid, comm) = owner_map
            .get(&entry.inode)
            .map(|(p, c)| (p.unwrap_or(0), c.clone()))
            .unwrap_or((0, None));
        let (pid_opt, comm_opt) = if pid == 0 {
            (None, None)
        } else {
            (Some(pid), comm)
        };
        connections.push(ConnectionEntry::from_listen(entry, pid_opt, comm_opt));
    }

    // Build ConnectionEntry for TCP ESTABLISHED (outbound)
    for (protocol, local_addr, local_port, remote_addr, remote_port, inode, tx_queue, rx_queue) in
        &tcp_established
    {
        let (pid, comm) = owner_map
            .get(inode)
            .map(|(p, c)| (p.unwrap_or(0), c.clone()))
            .unwrap_or((0, None));
        let (pid_opt, comm_opt) = if pid == 0 {
            (None, None)
        } else {
            (Some(pid), comm)
        };
        connections.push(ConnectionEntry::from_outbound_tcp(
            *protocol,
            *local_addr,
            *local_port,
            *remote_addr,
            *remote_port,
            "01", // ESTABLISHED
            *inode,
            pid_opt,
            comm_opt,
            *tx_queue,
            *rx_queue,
        ));
    }

    // Build ConnectionEntry for active UDP
    for (protocol, entry, tx_queue, rx_queue) in &udp_entries {
        let (pid, comm) = owner_map
            .get(&entry.inode)
            .map(|(p, c)| (p.unwrap_or(0), c.clone()))
            .unwrap_or((0, None));
        let (pid_opt, comm_opt) = if pid == 0 {
            (None, None)
        } else {
            (Some(pid), comm)
        };
        connections.push(ConnectionEntry::from_active_udp(
            *protocol,
            entry.local,
            entry.port,
            "0.0.0.0".parse().unwrap(), // UDP remote not tracked in /proc/net the same way
            0,
            entry.inode,
            pid_opt,
            comm_opt,
            *tx_queue,
            *rx_queue,
        ));
    }

    Ok(ScanResult {
        connections,
        lines_read,
        unparsed_lines,
    })
}

fn parse_u64_decimal(text: &str) -> Option<u64> {
    if text.is_empty() || !text.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    text.parse::<u64>().ok()
}

fn parse_tx_rx_queue(field: &str) -> (u64, u64) {
    let parts: Vec<&str> = field.split(':').collect();
    if parts.len() != 2 {
        return (0, 0);
    }
    let tx = parts[0].parse::<u64>().unwrap_or(0);
    let rx = parts[1].parse::<u64>().unwrap_or(0);
    (tx, rx)
}

fn current_timestamp() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Converts Unix timestamp to ISO 8601 format (UTC).
/// Uses civil-from-days algorithm to avoid external chrono dependency.
fn current_timestamp_iso() -> String {
    let secs = current_timestamp();
    iso8601(secs)
}

/// Converts Unix seconds to ISO 8601 string (UTC, no milliseconds).
/// Verified: 0 → 1970-01-01T00:00:00Z, 946684800 → 2000-01-01T00:00:00Z.
///
/// Verified: 0 → 1970-01-01, 946684800 → 2000-01-01,
/// 1609459199 → 2020-12-31T23:59:59, 1765152000 → 2025-12-08.
fn iso8601(secs: u64) -> String {
    let days = secs / 86_400;
    let rem = secs % 86_400;
    let hours = rem / 3600;
    let minutes = (rem % 3600) / 60;
    let seconds = rem % 60;

    let (year, month, day) = unix_days_to_ymd(days);

    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        year, month, day, hours, minutes, seconds
    )
}

/// Converts Unix epoch days (from 1970-01-01) to (year, month, day).
/// Simple year/month counter, std-only, verified against `date` command.
fn unix_days_to_ymd(mut days: u64) -> (u32, u32, u32) {
    fn is_leap(y: u32) -> bool {
        (y.is_multiple_of(4) && !y.is_multiple_of(100)) || y.is_multiple_of(400)
    }

    let mut y: u32 = 1970;
    while days >= 365 {
        let year_days = if is_leap(y) { 366u64 } else { 365 };
        if days >= year_days {
            days -= year_days;
            y += 1;
        } else {
            break;
        }
    }

    let feb = if is_leap(y) { 29u64 } else { 28 };
    let months = [31u64, feb, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31];
    let mut mo: u32 = 1;
    for &len in &months {
        if days >= len {
            days -= len;
            mo += 1;
        } else {
            break;
        }
    }

    (y, mo, days as u32 + 1)
}

/// Owner resolution result.
#[derive(Debug)]
pub struct OwnerResolution {
    pub pairs: Vec<OwnerPair>,
    pub unknown: Vec<u64>,
}

/// Shared owner scan: reads `/proc/<pid>/fd` symlinks and `/proc/<pid>/comm`,
/// resolving which kept socket inodes are held by which processes.
///
/// This is the single source of truth for owner resolution, used by both
/// `retris-cli` (TASK-007/008) and `retrisd` (TASK-009).
///
/// **Prune:** `scan_connections` prunes `prev_udp_state` inodes that no
/// longer appear in the scan, so a long-running daemon's map stays bounded
/// by the live UDP socket count.
pub fn scan_owners(
    source_root: &std::path::Path,
    entries: &[SocketEntry],
) -> Result<OwnerResolution> {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;

    let kept: BTreeSet<u64> = entries.iter().map(|entry| entry.inode).collect();
    let mut pairs: BTreeSet<(u64, u32)> = BTreeSet::new();
    let mut names: BTreeMap<u32, Option<String>> = BTreeMap::new();
    let mut fds_examined: u64 = 0;

    let proc_dir =
        fs::read_dir(source_root).map_err(|_| Error::internal("cannot read socket inventory"))?;
    let mut pids: Vec<u32> = Vec::new();
    for dir_entry in proc_dir {
        let Ok(dir_entry) = dir_entry else {
            continue;
        };
        let name = dir_entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let Ok(pid) = name.parse::<u32>() else {
            continue;
        };
        if pids.len() >= MAX_PROCESSES_SCANNED {
            return Err(crate::exposure::limits_error());
        }
        pids.push(pid);
    }
    pids.sort_unstable();
    for pid in pids {
        let pid_dir = source_root.join(pid.to_string());
        let fd_dir = match fs::read_dir(pid_dir.join("fd")) {
            Ok(dir) => dir,
            Err(_) => continue,
        };
        let mut fds: Vec<u32> = Vec::new();
        for dir_entry in fd_dir {
            let Ok(dir_entry) = dir_entry else {
                continue;
            };
            let name = dir_entry.file_name();
            let Some(name) = name.to_str() else {
                continue;
            };
            let Ok(fd) = name.parse::<u32>() else {
                continue;
            };
            if fds_examined >= MAX_FDS_EXAMINED {
                return Err(crate::exposure::limits_error());
            }
            fds_examined += 1;
            fds.push(fd);
        }
        fds.sort_unstable();
        for fd in fds {
            let target = match fs::read_link(pid_dir.join("fd").join(fd.to_string())) {
                Ok(target) => target,
                Err(_) => continue,
            };
            let Some(inode) = socket_inode(&target) else {
                continue;
            };
            if !kept.contains(&inode) {
                continue;
            }
            let comm = match names.get(&pid) {
                Some(cached) => cached.clone(),
                None => {
                    let comm = read_comm(source_root, pid).map(|raw| sanitise_comm(&raw));
                    names.insert(pid, comm.clone());
                    comm
                }
            };
            let Some(_comm) = comm else {
                continue;
            };
            pairs.insert((inode, pid));
        }
    }
    let mut owned: BTreeSet<u64> = BTreeSet::new();
    for (inode, _) in &pairs {
        owned.insert(*inode);
    }
    let unknown: Vec<u64> = kept.difference(&owned).copied().collect();
    let pairs: Vec<OwnerPair> = pairs
        .iter()
        .filter_map(|(inode, pid)| {
            names
                .get(pid)
                .and_then(|comm| comm.as_ref())
                .map(|comm| OwnerPair {
                    inode: *inode,
                    pid: *pid,
                    comm: comm.clone(),
                })
        })
        .collect();
    Ok(OwnerResolution { pairs, unknown })
}

fn socket_inode(target: &std::path::Path) -> Option<u64> {
    let target = target.to_str()?;
    let inner = target.strip_prefix("socket:[")?.strip_suffix(']')?;
    if inner.is_empty() || !inner.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    inner.parse::<u64>().ok()
}

fn read_comm(source_root: &std::path::Path, pid: u32) -> Option<String> {
    use std::fs;
    let bytes = fs::read(source_root.join(pid.to_string()).join("comm")).ok()?;
    Some(String::from_utf8_lossy(&bytes).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::exposure::SocketProtocol;

    #[test]
    fn daemon_config_default_interval() {
        let config = DaemonConfig {
            scan_interval_secs: 30,
            rules_path: "/etc/retris/rules.yaml".to_string(),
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
            cloud_sync_interval_secs: DEFAULT_CLOUD_SYNC_INTERVAL_SECS,
            cloud_sync_curl_path: None,
            cloud_sync_timeout_secs: DEFAULT_CLOUD_SYNC_TIMEOUT_SECS,
            cloud_sync_allow_localhost: false,
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        };
        assert!(config.validate().is_ok());
    }

    #[test]
    fn daemon_config_interval_too_low() {
        let config = DaemonConfig {
            scan_interval_secs: 5,
            rules_path: "/etc/retris/rules.yaml".to_string(),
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
            cloud_sync_interval_secs: DEFAULT_CLOUD_SYNC_INTERVAL_SECS,
            cloud_sync_curl_path: None,
            cloud_sync_timeout_secs: DEFAULT_CLOUD_SYNC_TIMEOUT_SECS,
            cloud_sync_allow_localhost: false,
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        };
        let err = config.validate().unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Usage);
    }

    #[test]
    fn daemon_config_interval_too_high() {
        let config = DaemonConfig {
            scan_interval_secs: 4000,
            rules_path: "/etc/retris/rules.yaml".to_string(),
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
            cloud_sync_interval_secs: DEFAULT_CLOUD_SYNC_INTERVAL_SECS,
            cloud_sync_curl_path: None,
            cloud_sync_timeout_secs: DEFAULT_CLOUD_SYNC_TIMEOUT_SECS,
            cloud_sync_allow_localhost: false,
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        };
        let err = config.validate().unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Usage);
    }

    #[test]
    fn daemon_config_validates_allow_remote_policy_invariants() {
        const VALID_KEY: &str = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
        let base = DaemonConfig {
            scan_interval_secs: 30,
            rules_path: "/etc/retris/rules.yaml".to_string(),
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
            cloud_sync_enabled: true,
            cloud_sync_state_dir: Some("/var/lib/retris/cloud".to_string()),
            cloud_sync_interval_secs: DEFAULT_CLOUD_SYNC_INTERVAL_SECS,
            cloud_sync_curl_path: None,
            cloud_sync_timeout_secs: DEFAULT_CLOUD_SYNC_TIMEOUT_SECS,
            cloud_sync_allow_localhost: false,
            allow_remote_policy: true,
            policy_signing_public_keys: vec![VALID_KEY.to_string()],
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        };
        assert!(base.validate().is_ok());

        let mut no_sync = base.clone();
        no_sync.cloud_sync_enabled = false;
        assert!(no_sync.validate().is_err());

        let mut no_dir = base.clone();
        no_dir.cloud_sync_state_dir = None;
        assert!(no_dir.validate().is_err());

        let mut no_keys = base.clone();
        no_keys.policy_signing_public_keys.clear();
        assert!(no_keys.validate().is_err());

        let mut upper_key = base.clone();
        upper_key.policy_signing_public_keys = vec![VALID_KEY.to_ascii_uppercase()];
        assert!(upper_key.validate().is_err());

        let mut too_many = base.clone();
        too_many.policy_signing_public_keys = vec![VALID_KEY.to_string(); 5];
        assert!(too_many.validate().is_err());
    }

    #[test]
    fn daemon_config_validates_allow_remote_approval_and_disjoint_keys() {
        const T2_KEY: &str = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
        const T4_KEY: &str = "0b47823e71095dd59be78ac271c576ef389f87b64561ab07cf9a4ebcd02d2041";
        let base = DaemonConfig {
            scan_interval_secs: 30,
            rules_path: "/etc/retris/rules.yaml".to_string(),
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
            cloud_sync_enabled: true,
            cloud_sync_state_dir: Some("/var/lib/retris/cloud".to_string()),
            cloud_sync_interval_secs: DEFAULT_CLOUD_SYNC_INTERVAL_SECS,
            cloud_sync_curl_path: None,
            cloud_sync_timeout_secs: DEFAULT_CLOUD_SYNC_TIMEOUT_SECS,
            cloud_sync_allow_localhost: false,
            allow_remote_policy: false,
            policy_signing_public_keys: vec![T2_KEY.to_ascii_uppercase()],
            allow_remote_approval: true,
            remote_op_signing_public_keys: vec![T4_KEY.to_string()],
        };
        assert!(base.validate().is_ok());

        // Case-insensitive overlap caught even when allow_remote_policy == false.
        let mut overlap = base.clone();
        overlap.remote_op_signing_public_keys = vec![T2_KEY.to_string()];
        assert!(overlap.validate().is_err());

        let mut no_sync = base.clone();
        no_sync.cloud_sync_enabled = false;
        assert!(no_sync.validate().is_err());

        let mut blank_dir = base.clone();
        blank_dir.cloud_sync_state_dir = Some("   ".to_string());
        assert!(blank_dir.validate().is_err());

        let mut empty_keys = base.clone();
        empty_keys.remote_op_signing_public_keys.clear();
        assert!(empty_keys.validate().is_err());

        let mut upper_key = base.clone();
        upper_key.remote_op_signing_public_keys = vec![T4_KEY.to_ascii_uppercase()];
        assert!(upper_key.validate().is_err());

        let mut five_keys = base.clone();
        five_keys.remote_op_signing_public_keys = vec![T4_KEY.to_string(); 5];
        assert!(five_keys.validate().is_err());
    }

    #[test]
    fn policy_engine_from_yaml() {
        let yaml = r#"
- id: "test-rule"
  description: "Test rule"
  match:
    type: "listen"
    protocol: ["tcp"]
    local_port: 22
    exposure_class: "public"
  severity: "high"
  tags: ["test"]
"#;
        let rules: Vec<PolicyRule> = crate::yaml::from_yaml_slice(yaml.as_bytes()).unwrap();
        let engine = PolicyEngine::new(rules).unwrap();
        assert_eq!(engine.rules.len(), 1);
        assert_eq!(engine.rules[0].id, "test-rule");
    }

    #[test]
    fn policy_engine_invalid_severity() {
        let yaml = r#"
- id: "test-rule"
  description: "Test rule"
  match:
    type: "listen"
  severity: "invalid"
  tags: []
"#;
        let rules: Vec<PolicyRule> = crate::yaml::from_yaml_slice(yaml.as_bytes()).unwrap();
        let err = PolicyEngine::new(rules).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Usage);
    }

    #[test]
    fn listen_match_exact_port() {
        let yaml = r#"
- id: "ssh-public"
  description: "SSH on public"
  match:
    type: "listen"
    protocol: ["tcp"]
    local_port: 22
    exposure_class: "public"
  severity: "high"
  tags: []
"#;
        let rules: Vec<PolicyRule> = crate::yaml::from_yaml_slice(yaml.as_bytes()).unwrap();
        let engine = PolicyEngine::new(rules).unwrap();

        let conn = ConnectionEntry {
            protocol: SocketProtocol::Tcp,
            local_addr: "0.0.0.0".parse().unwrap(),
            local_port: 22,
            remote_addr: "0.0.0.0".parse().unwrap(),
            remote_port: 0,
            state: "0A".to_string(),
            inode: 1,
            pid: Some(123),
            comm: Some("sshd".to_string()),
            exposure_class: ExposureClass::Any, // 0.0.0.0 is Any, not Public
            is_listen: true,
            timestamp: current_timestamp(),
            tx_queue: 0,
            rx_queue: 0,
        };

        // Exposure class Any != Public, so no match
        let matches = engine.evaluate(std::slice::from_ref(&conn));
        assert_eq!(matches.len(), 0);

        // Change to public IP
        let conn_public = ConnectionEntry {
            local_addr: "8.8.8.8".parse().unwrap(),
            exposure_class: ExposureClass::Public,
            ..conn
        };
        let matches = engine.evaluate(&[conn_public]);
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].rule_id, Some("ssh-public".to_string()));
        assert_eq!(matches[0].severity, Some("high".to_string()));
    }

    #[test]
    fn connection_entry_from_listen() {
        let entry = crate::exposure::SocketEntry {
            protocol: SocketProtocol::Tcp,
            local: "0.0.0.0".parse().unwrap(),
            port: 22,
            inode: 12345,
        };
        let conn = ConnectionEntry::from_listen(&entry, Some(100), Some("sshd".to_string()));
        assert_eq!(conn.local_port, 22);
        assert_eq!(conn.pid, Some(100));
        assert_eq!(conn.comm, Some("sshd".to_string()));
        assert!(conn.is_listen);
        assert_eq!(conn.exposure_class, ExposureClass::Any);
    }

    #[test]
    fn jsonl_context_from_connection() {
        let conn = ConnectionEntry {
            protocol: SocketProtocol::Tcp,
            local_addr: "0.0.0.0".parse().unwrap(),
            local_port: 22,
            remote_addr: "0.0.0.0".parse().unwrap(),
            remote_port: 0,
            state: "0A".to_string(),
            inode: 12345,
            pid: Some(100),
            comm: Some("sshd".to_string()),
            exposure_class: ExposureClass::Any,
            is_listen: true,
            timestamp: 1234567890,
            tx_queue: 0,
            rx_queue: 0,
        };
        let ctx = JsonlContext::from(&conn);
        assert_eq!(ctx.protocol, "tcp");
        assert_eq!(ctx.local_addr, "0.0.0.0");
        assert_eq!(ctx.local_port, 22);
        assert_eq!(ctx.pid, Some(100));
        assert_eq!(ctx.comm, Some("sshd".to_string()));
        assert_eq!(ctx.exposure_class, "any");
        assert!(ctx.is_listen);
    }

    // ── ISO 8601 tests ────────────────────────────────────────────

    #[test]
    fn iso8601_epoch_zero() {
        assert_eq!(iso8601(0), "1970-01-01T00:00:00Z");
    }

    #[test]
    fn iso8601_known_dates() {
        // 2000-01-01T00:00:00Z
        assert_eq!(iso8601(946_684_800), "2000-01-01T00:00:00Z");
        // 2020-12-31T23:59:59Z
        assert_eq!(iso8601(1_609_459_199), "2020-12-31T23:59:59Z");
        // 2025-12-08T00:00:00Z = 1_765_132_800
        assert_eq!(iso8601(1_765_152_000), "2025-12-08T00:00:00Z");
    }

    #[test]
    fn current_timestamp_iso_has_iso_format() {
        let s = current_timestamp_iso();
        // Format: YYYY-MM-DDTHH:MM:SSZ
        assert_eq!(s.len(), 20, "{s}");
        assert!(s.ends_with('Z'));
        assert!(s.as_bytes()[4] == b'-');
        assert!(s.as_bytes()[7] == b'-');
        assert!(s.as_bytes()[10] == b'T');
    }

    // ── outbound TCP emission tests ───────────────────────────────

    #[test]
    fn from_outbound_tcp_creates_non_listen_entry() {
        use std::net::IpAddr;
        let local: IpAddr = "10.0.0.5".parse().unwrap();
        let remote: IpAddr = "8.8.8.8".parse().unwrap();
        let conn = ConnectionEntry::from_outbound_tcp(
            SocketProtocol::Tcp,
            local,
            443,
            remote,
            443,
            "01",
            999,
            Some(42),
            Some("curl".to_string()),
            100,
            200,
        );
        assert!(!conn.is_listen);
        assert_eq!(conn.local_addr, local);
        assert_eq!(conn.local_port, 443);
        assert_eq!(conn.remote_addr, remote);
        assert_eq!(conn.remote_port, 443);
        assert_eq!(conn.state, "01");
        assert_eq!(conn.inode, 999);
        assert_eq!(conn.pid, Some(42));
        assert_eq!(conn.comm, Some("curl".to_string()));
        assert_eq!(conn.tx_queue, 100);
        assert_eq!(conn.rx_queue, 200);
    }

    #[test]
    fn outbound_match_rules_work_with_established() {
        let yaml = r#"
- id: "c2-beacon"
  description: "C2 beacon detection"
  match:
    type: "outbound"
    protocol: ["tcp"]
    remote_port: [443]
    min_connections: 2
    window_seconds: 300
  severity: "critical"
  tags: ["c2"]
"#;
        let rules: Vec<PolicyRule> = crate::yaml::from_yaml_slice(yaml.as_bytes()).unwrap();
        let engine = PolicyEngine::new(rules).unwrap();

        let now = current_timestamp();
        let c1 = ConnectionEntry::from_outbound_tcp(
            SocketProtocol::Tcp,
            "10.0.0.5".parse().unwrap(),
            50001,
            "192.0.2.1".parse().unwrap(),
            443,
            "01",
            100,
            Some(1),
            Some("app".to_string()),
            0,
            0,
        );
        let c2 = ConnectionEntry::from_outbound_tcp(
            SocketProtocol::Tcp,
            "10.0.0.5".parse().unwrap(),
            50002,
            "192.0.2.1".parse().unwrap(),
            443,
            "01",
            101,
            Some(1),
            Some("app".to_string()),
            0,
            0,
        );
        let mut conns = vec![c1, c2];
        for c in &mut conns {
            c.timestamp = now;
        }

        let events = engine.evaluate(&conns);
        assert_eq!(
            events.len(),
            2,
            "both connections to same remote should match"
        );
        for e in &events {
            assert_eq!(e.rule_id, Some("c2-beacon".to_string()));
            assert_eq!(e.severity, Some("critical".to_string()));
            assert!(!e.context.is_listen);
        }
        let _ = now;
    }

    // ── scan_owners tests ─────────────────────────────────────────

    #[test]
    fn scan_owners_missing_root_is_internal_error() {
        let err = scan_owners(std::path::Path::new("/nonexistent"), &[]).unwrap_err();
        assert_eq!(err.kind(), crate::error::ErrorKind::Internal);
    }

    #[test]
    fn scan_owners_empty_entries_no_pairs() {
        let dir = std::env::temp_dir().join("retris-task-009-empty-scan");
        let _ = std::fs::create_dir_all(&dir);
        let result = scan_owners(&dir, &[]).expect("must succeed");
        assert!(result.pairs.is_empty());
        assert!(result.unknown.is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn scan_connections_prunes_stale_udp_inodes() {
        // Minimal fixture: header-only socket tables (no live sockets).
        let root =
            std::env::temp_dir().join(format!("retris-task-009-prune-{}", std::process::id()));
        let net = root.join("net");
        std::fs::create_dir_all(&net).expect("create net dir");
        let header = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt uid  timeout inode\n";
        for f in ["tcp", "tcp6", "udp", "udp6"] {
            std::fs::write(net.join(f), header).expect("write fixture table");
        }

        // Seed dead inodes from a previous scan; none appear in this scan.
        let mut state: BTreeMap<u64, (u64, u64)> = BTreeMap::new();
        state.insert(111, (0, 0));
        state.insert(222, (5, 7));

        let result = scan_connections(&root, &mut state).expect("scan must succeed");
        assert!(result.connections.is_empty());
        assert!(
            state.is_empty(),
            "stale UDP inodes must be pruned, got {state:?}"
        );
        let _ = std::fs::remove_dir_all(&root);
    }

    // ── TASK-010: ConnectionTracker ─────────────────────────────────

    fn listen_entry(inode: u64, port: u16, ts: u64) -> ConnectionEntry {
        let entry = crate::exposure::SocketEntry {
            protocol: SocketProtocol::Tcp,
            local: "0.0.0.0".parse().unwrap(),
            port,
            inode,
        };
        let mut conn = ConnectionEntry::from_listen(&entry, Some(100), Some("sshd".to_string()));
        conn.timestamp = ts;
        conn
    }

    #[test]
    fn tracker_baseline_then_opened_closed() {
        let mut tracker = ConnectionTracker::new();
        let d0 = tracker.observe(&[listen_entry(1, 22, 1000)], 1000);
        assert_eq!(d0.opened.len(), 1, "first scan is the baseline");
        assert!(d0.closed.is_empty());

        let d1 = tracker.observe(&[listen_entry(1, 22, 1030)], 1030);
        assert!(
            d1.opened.is_empty() && d1.closed.is_empty(),
            "unchanged: no delta"
        );

        let d2 = tracker.observe(&[], 1060);
        assert!(d2.opened.is_empty());
        assert_eq!(d2.closed.len(), 1);
        assert_eq!(d2.closed[0].inode, 1, "closed carries last-seen snapshot");

        let d3 = tracker.observe(&[], 1090);
        assert!(
            d3.opened.is_empty() && d3.closed.is_empty(),
            "closed fires once"
        );
    }

    #[test]
    fn tracker_opened_sorted_ascending_by_key() {
        let mut tracker = ConnectionTracker::new();
        let d = tracker.observe(
            &[listen_entry(9, 443, 1000), listen_entry(1, 22, 1000)],
            1000,
        );
        assert_eq!(
            d.opened.iter().map(|c| c.local_port).collect::<Vec<_>>(),
            [22, 443],
            "opened sorted ascending by key"
        );
    }

    #[test]
    fn tracker_eviction_is_silent_and_reappearance_is_opened() {
        let mut tracker = ConnectionTracker::new();
        // One entry at t=1000.
        tracker.observe(&[listen_entry(1, 22, 1000)], 1000);
        // Flood with MAX_TRACKED_CONNECTIONS fresh keys at t=2000 (new inodes).
        let flood: Vec<ConnectionEntry> = (0..MAX_TRACKED_CONNECTIONS as u64)
            .map(|i| listen_entry(10_000 + i, 22, 2000))
            .collect();
        let d = tracker.observe(&flood, 2000);
        assert_eq!(tracker.len(), MAX_TRACKED_CONNECTIONS, "window capped");
        assert!(d.closed.is_empty(), "evicted keys emit no closed");
        // The evicted key reappears -> fresh opened.
        let d2 = tracker.observe(&[listen_entry(1, 22, 2030)], 2030);
        assert!(
            d2.opened.iter().any(|c| c.inode == 1),
            "reappearance is opened"
        );
    }

    #[test]
    fn tracker_reused_inode_same_tuple_is_same_connection() {
        // Q4 heuristic: same 5-tuple + inode across scans = same connection,
        // even if owner name changed.
        let mut tracker = ConnectionTracker::new();
        tracker.observe(&[listen_entry(7, 22, 1000)], 1000);
        let mut again = listen_entry(7, 22, 1030);
        again.comm = Some("renamed".to_string());
        let d = tracker.observe(&[again], 1030);
        assert!(d.opened.is_empty() && d.closed.is_empty());
    }

    #[test]
    fn daemon_config_cloud_sync_defaults_and_validation() {
        let yaml = "rules_path: /etc/retris/rules.yaml\n";
        let cfg: DaemonConfig =
            crate::yaml::from_yaml_slice(yaml.as_bytes()).expect("parse minimal yaml");
        assert!(!cfg.cloud_sync_enabled);
        assert_eq!(
            cfg.cloud_sync_interval_secs,
            DEFAULT_CLOUD_SYNC_INTERVAL_SECS
        );
        assert_eq!(cfg.cloud_sync_timeout_secs, DEFAULT_CLOUD_SYNC_TIMEOUT_SECS);
        assert!(!cfg.cloud_sync_allow_localhost);
        assert!(cfg.validate().is_ok());

        let mut enabled_no_dir = cfg.clone();
        enabled_no_dir.cloud_sync_enabled = true;
        assert!(enabled_no_dir.validate().is_err());

        let mut bad_interval = cfg.clone();
        bad_interval.cloud_sync_interval_secs = 10;
        assert!(bad_interval.validate().is_err());

        let mut bad_timeout = cfg;
        bad_timeout.cloud_sync_timeout_secs = 90;
        assert!(bad_timeout.validate().is_err());
    }
}
