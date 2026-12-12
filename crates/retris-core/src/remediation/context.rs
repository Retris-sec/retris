//! Deterministic context enrichment for M2 detection events (TASK-015 AC1).

use crate::error::{Error, Result};
use crate::firewall::{
    validate_block, BlockProtocol, BlockRequest, LockoutContext, DEFAULT_BLOCK_DURATION_SECS,
};
use crate::remediation::types::{
    DetectionInput, RemediationAction, RemediationContext, RemediationId, MAX_BLAST_RADIUS_CHARS,
    MAX_SUMMARY_CHARS,
};

/// Sanitises untrusted summary/rule text to printable ASCII/UTF-8 without
/// control characters, line/paragraph separators, or oversized payloads.
pub fn sanitise_summary(raw: &str, max_chars: usize) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}' {
            out.push(' ');
        } else {
            out.push(ch);
        }
        if out.chars().count() >= max_chars {
            break;
        }
    }
    out.trim().to_string()
}

/// Enriches a validated M2 detection event into a [`RemediationContext`].
///
/// Validates the candidate [`BlockRequest`] against [`LockoutContext`] so
/// protected/management addresses never produce an actionable block proposal.
pub fn enrich_detection(
    id: RemediationId,
    input: &DetectionInput,
    repeat_count: u32,
    lockout: &LockoutContext,
) -> Result<RemediationContext> {
    let repeat_bonus: u16 = u16::try_from(repeat_count.min(4)).unwrap_or(4) * 5;
    let (block, base_score, vector, asset, evidence) = match input {
        DetectionInput::SshBruteForce {
            source,
            attempts,
            port,
        } => {
            let block = BlockRequest {
                source: *source,
                protocol: BlockProtocol::Tcp,
                port: *port,
                duration_secs: DEFAULT_BLOCK_DURATION_SECS,
            };
            let base: u16 = if *attempts >= 20 { 75 } else { 60 };
            (
                block,
                base,
                "ssh_brute_force".to_string(),
                format!("sshd/tcp:{port}"),
                format!("src={source} attempts={attempts} repeat={repeat_count}"),
            )
        }
        DetectionInput::SshAuthFailure {
            source,
            port,
            failures_in_window,
        } => {
            let block = BlockRequest {
                source: *source,
                protocol: BlockProtocol::Tcp,
                port: *port,
                duration_secs: DEFAULT_BLOCK_DURATION_SECS,
            };
            let base: u16 = if *failures_in_window >= 10 { 70 } else { 55 };
            (
                block,
                base,
                "ssh_live_auth_anomaly".to_string(),
                format!("sshd/tcp:{port}"),
                format!("src={source} failures={failures_in_window} repeat={repeat_count}"),
            )
        }
        DetectionInput::PolicyAlert {
            rule_id,
            severity,
            remote_addr,
            protocol,
            remote_port,
        } => {
            let block = BlockRequest {
                source: *remote_addr,
                protocol: *protocol,
                port: *remote_port,
                duration_secs: DEFAULT_BLOCK_DURATION_SECS,
            };
            let base: u16 = match severity.as_str() {
                "critical" => 80,
                "high" => 70,
                "medium" => 50,
                _ => 35,
            };
            let clean_rule = sanitise_summary(rule_id, 64);
            let clean_sev = sanitise_summary(severity, 16);
            (
                block,
                base,
                format!("policy_alert:{clean_rule}"),
                format!("{}/{}:{}", protocol.name(), remote_port, remote_addr),
                format!("rule={clean_rule} sev={clean_sev} repeat={repeat_count}"),
            )
        }
        DetectionInput::ConnectionDelta {
            remote_addr,
            protocol,
            remote_port,
            opened_count,
        } => {
            let block = BlockRequest {
                source: *remote_addr,
                protocol: *protocol,
                port: *remote_port,
                duration_secs: DEFAULT_BLOCK_DURATION_SECS,
            };
            let base: u16 = if *opened_count >= 50 { 65 } else { 45 };
            (
                block,
                base,
                "connection_delta_spike".to_string(),
                format!("{}/{}:{}", protocol.name(), remote_port, remote_addr),
                format!("src={remote_addr} opened={opened_count} repeat={repeat_count}"),
            )
        }
    };

    validate_block(&block, lockout).map_err(|_| Error::usage("target refused by lockout guard"))?;

    let risk_score = u8::try_from((base_score + repeat_bonus).min(100)).unwrap_or(100);
    let blast_radius = sanitise_summary(
        &format!(
            "single_ipv4 {} {}/{} timeout={}s",
            block.source,
            block.protocol.name(),
            block.port,
            block.duration_secs
        ),
        MAX_BLAST_RADIUS_CHARS,
    );

    Ok(RemediationContext {
        id,
        risk_score,
        affected_asset: sanitise_summary(&asset, MAX_SUMMARY_CHARS),
        attack_vector: sanitise_summary(&vector, MAX_SUMMARY_CHARS),
        action: RemediationAction::TemporaryFirewallBlock(block),
        evidence: sanitise_summary(&evidence, MAX_SUMMARY_CHARS),
        blast_radius,
    })
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn remediation_context_enriches_ssh_brute_force_deterministically() {
        let id = RemediationId::new(1).expect("valid id");
        let input = DetectionInput::SshBruteForce {
            source: Ipv4Addr::new(203, 0, 113, 10),
            attempts: 25,
            port: 22,
        };
        let ctx = enrich_detection(id, &input, 2, &LockoutContext::default()).expect("enriched");
        assert_eq!(ctx.id.get(), 1);
        assert_eq!(ctx.risk_score, 85);
        assert_eq!(ctx.affected_asset, "sshd/tcp:22");
        assert_eq!(ctx.attack_vector, "ssh_brute_force");
        assert!(ctx.blast_radius.contains("203.0.113.10"));
    }

    #[test]
    fn remediation_context_rejects_lockout_ssh_peer() {
        let id = RemediationId::new(2).expect("valid id");
        let peer = Ipv4Addr::new(198, 51, 100, 4);
        let lockout = LockoutContext {
            ssh_peers: vec![peer],
            own_addrs: vec![],
        };
        let input = DetectionInput::SshAuthFailure {
            source: peer,
            port: 22,
            failures_in_window: 12,
        };
        assert!(enrich_detection(id, &input, 0, &lockout).is_err());
    }

    #[test]
    fn remediation_context_sanitises_control_chars_in_policy_alert() {
        let id = RemediationId::new(3).expect("valid id");
        let input = DetectionInput::PolicyAlert {
            rule_id: "rule\n\x1b[31m-1".to_string(),
            severity: "critical".to_string(),
            remote_addr: Ipv4Addr::new(192, 0, 2, 55),
            protocol: BlockProtocol::Tcp,
            remote_port: 4444,
        };
        let ctx = enrich_detection(id, &input, 5, &LockoutContext::default()).expect("enriched");
        assert_eq!(ctx.risk_score, 100);
        assert!(!ctx.attack_vector.chars().any(char::is_control));
        assert!(!ctx.evidence.chars().any(char::is_control));
    }
}
