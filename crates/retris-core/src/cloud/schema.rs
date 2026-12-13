//! Strict 4-schema allowlist JSON encoder for cloud ingest (TASK-023).

use std::fmt::Write as _;

use crate::vuln::sha256::sha256_hex;
use crate::{Error, ErrorKind, Result};

/// Wire schema version matching `@retris-cloud/contracts`.
pub const CLOUD_SCHEMA_VERSION: u8 = 1;

/// Maximum raw UTF-8 byte size for a single ingest batch (256 KiB).
pub const MAX_INGEST_BYTES: usize = 262_144;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostHeartbeat {
    pub host_id: String,
    pub agent_version: String,
    pub distro: String,
    pub distro_version: String,
    pub uptime_secs: u64,
    pub sync_ts_utc: String,
    pub state_hash: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PostureSummary {
    pub listening_public_count: u64,
    pub listening_local_count: u64,
    pub active_blocks_count: u64,
    pub pending_remediations_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertSummary {
    pub rule_id: String,
    pub severity: String,
    pub event_type: String,
    pub count_in_window: u64,
    pub first_seen_utc: String,
    pub last_seen_utc: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VulnSummary {
    pub advisory_id: String,
    pub cve_ids: Vec<String>,
    pub severity: String,
    pub package_name: String,
    pub installed_evr: String,
    pub fixed_evr: String,
    pub exposure_correlated: bool,
    pub kev: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IngestBatch {
    pub schema_version: u8,
    pub host_heartbeat: HostHeartbeat,
    pub posture_summary: Option<PostureSummary>,
    pub alert_summary: Vec<AlertSummary>,
    pub vuln_summary: Vec<VulnSummary>,
}

/// Validate canonical lowercase/uppercase UUID format (`8-4-4-4-12`).
pub fn validate_uuid(id: &str) -> Result<String> {
    let bytes = id.as_bytes();
    let valid_len = bytes.len() == 36;
    let valid_hyphens = valid_len
        && bytes[8] == b'-'
        && bytes[13] == b'-'
        && bytes[18] == b'-'
        && bytes[23] == b'-';
    let valid_hex = valid_hyphens
        && bytes
            .iter()
            .enumerate()
            .all(|(i, b)| matches!(i, 8 | 13 | 18 | 23) || b.is_ascii_hexdigit());
    if !valid_hex {
        return Err(Error::new(ErrorKind::Usage, "host_id must be a valid UUID"));
    }
    Ok(id.to_ascii_lowercase())
}

/// Compute deterministic SHA-256 hex digest over summary state (for delta-skip).
pub fn compute_state_hash(
    posture: Option<&PostureSummary>,
    alerts: &[AlertSummary],
    vulns: &[VulnSummary],
) -> String {
    let mut buf = String::new();
    if let Some(p) = posture {
        let _ = write!(
            buf,
            "p:{},{},{},{};",
            p.listening_public_count,
            p.listening_local_count,
            p.active_blocks_count,
            p.pending_remediations_count
        );
    } else {
        buf.push_str("p:none;");
    }
    for a in alerts {
        let _ = write!(
            buf,
            "a:{}:{}:{}:{}:{}:{};",
            a.rule_id,
            a.severity,
            a.event_type,
            a.count_in_window,
            a.first_seen_utc,
            a.last_seen_utc
        );
    }
    for v in vulns {
        let _ = write!(
            buf,
            "v:{}:{}:{}:{}:{}:{}:{}:{};",
            v.advisory_id,
            v.cve_ids.join(","),
            v.severity,
            v.package_name,
            v.installed_evr,
            v.fixed_evr,
            v.exposure_correlated,
            v.kev
        );
    }
    sha256_hex(buf.as_bytes())
}

/// Encode [`IngestBatch`] into strict allowlist JSON and enforce `<= 256 KiB`.
pub fn encode_ingest_batch(batch: &IngestBatch) -> Result<String> {
    if batch.schema_version != CLOUD_SCHEMA_VERSION {
        return Err(Error::new(
            ErrorKind::Usage,
            "unsupported cloud schema_version",
        ));
    }
    let host_id = validate_uuid(&batch.host_heartbeat.host_id)?;
    let mut out = String::with_capacity(512);
    out.push('{');
    let _ = write!(out, "\"schema_version\":{},", batch.schema_version);

    out.push_str("\"host_heartbeat\":{");
    push_kv_str(&mut out, "host_id", &host_id, true);
    push_kv_str(
        &mut out,
        "agent_version",
        &batch.host_heartbeat.agent_version,
        true,
    );
    push_kv_str(&mut out, "distro", &batch.host_heartbeat.distro, true);
    push_kv_str(
        &mut out,
        "distro_version",
        &batch.host_heartbeat.distro_version,
        true,
    );
    let _ = write!(out, "\"uptime_secs\":{},", batch.host_heartbeat.uptime_secs);
    push_kv_str(
        &mut out,
        "sync_ts_utc",
        &batch.host_heartbeat.sync_ts_utc,
        true,
    );
    push_kv_str(
        &mut out,
        "state_hash",
        &batch.host_heartbeat.state_hash,
        false,
    );
    out.push('}');

    if let Some(p) = &batch.posture_summary {
        let _ = write!(
            out,
            ",\"posture_summary\":{{\"listening_public_count\":{},\"listening_local_count\":{},\"active_blocks_count\":{},\"pending_remediations_count\":{}}}",
            p.listening_public_count,
            p.listening_local_count,
            p.active_blocks_count,
            p.pending_remediations_count
        );
    }

    if !batch.alert_summary.is_empty() {
        out.push_str(",\"alert_summary\":[");
        for (idx, a) in batch.alert_summary.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('{');
            push_kv_str(&mut out, "rule_id", &a.rule_id, true);
            push_kv_str(&mut out, "severity", &a.severity, true);
            push_kv_str(&mut out, "event_type", &a.event_type, true);
            let _ = write!(out, "\"count_in_window\":{},", a.count_in_window);
            push_kv_str(&mut out, "first_seen_utc", &a.first_seen_utc, true);
            push_kv_str(&mut out, "last_seen_utc", &a.last_seen_utc, false);
            out.push('}');
        }
        out.push(']');
    }

    if !batch.vuln_summary.is_empty() {
        out.push_str(",\"vuln_summary\":[");
        for (idx, v) in batch.vuln_summary.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('{');
            push_kv_str(&mut out, "advisory_id", &v.advisory_id, true);
            out.push_str("\"cve_ids\":[");
            for (c_idx, cve) in v.cve_ids.iter().enumerate() {
                if c_idx > 0 {
                    out.push(',');
                }
                push_json_str(&mut out, cve);
            }
            out.push_str("],");
            push_kv_str(&mut out, "severity", &v.severity, true);
            push_kv_str(&mut out, "package_name", &v.package_name, true);
            push_kv_str(&mut out, "installed_evr", &v.installed_evr, true);
            push_kv_str(&mut out, "fixed_evr", &v.fixed_evr, true);
            let _ = write!(
                out,
                "\"exposure_correlated\":{},\"kev\":{}",
                v.exposure_correlated, v.kev
            );
            out.push('}');
        }
        out.push(']');
    }

    out.push('}');
    if out.len() > MAX_INGEST_BYTES {
        return Err(Error::new(
            ErrorKind::Usage,
            format!(
                "encoded ingest batch exceeds MAX_INGEST_BYTES ({} > {})",
                out.len(),
                MAX_INGEST_BYTES
            ),
        ));
    }
    Ok(out)
}

fn push_kv_str(out: &mut String, key: &str, val: &str, trailing_comma: bool) {
    push_json_str(out, key);
    out.push(':');
    push_json_str(out, val);
    if trailing_comma {
        out.push(',');
    }
}

pub(crate) fn push_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_batch() -> IngestBatch {
        let posture = PostureSummary {
            listening_public_count: 1,
            listening_local_count: 3,
            active_blocks_count: 0,
            pending_remediations_count: 0,
        };
        let state_hash = compute_state_hash(Some(&posture), &[], &[]);
        IngestBatch {
            schema_version: 1,
            host_heartbeat: HostHeartbeat {
                host_id: "11111111-1111-4111-8111-111111111111".to_string(),
                agent_version: "0.1.0".to_string(),
                distro: "fedora".to_string(),
                distro_version: "44".to_string(),
                uptime_secs: 420,
                sync_ts_utc: "2026-12-13T07:00:00Z".to_string(),
                state_hash,
            },
            posture_summary: Some(posture),
            alert_summary: Vec::new(),
            vuln_summary: Vec::new(),
        }
    }

    #[test]
    fn encodes_allowlisted_batch_and_escapes_strings() {
        let mut batch = sample_batch();
        batch.alert_summary.push(AlertSummary {
            rule_id: "ssh\"quote\\slash".to_string(),
            severity: "high".to_string(),
            event_type: "ssh_auth_failure_burst".to_string(),
            count_in_window: 5,
            first_seen_utc: "2026-12-13T06:55:00Z".to_string(),
            last_seen_utc: "2026-12-13T06:59:00Z".to_string(),
        });
        let json = encode_ingest_batch(&batch).expect("encode ok");
        assert!(json.contains("\"schema_version\":1"));
        assert!(json.contains("ssh\\\"quote\\\\slash"));
        assert!(!json.contains("raw_log"));
    }

    #[test]
    fn rejects_oversized_batch_over_256kib() {
        let mut batch = sample_batch();
        for i in 0..2000 {
            batch.vuln_summary.push(VulnSummary {
                advisory_id: format!("FEDORA-2026-{i:04}"),
                cve_ids: vec!["CVE-2026-0001".to_string()],
                severity: "high".to_string(),
                package_name: "openssl-libs".to_string(),
                installed_evr: "1:3.2.1-1.fc44".to_string(),
                fixed_evr: "1:3.2.2-1.fc44".to_string(),
                exposure_correlated: true,
                kev: false,
            });
        }
        assert!(encode_ingest_batch(&batch).is_err());
    }
}
