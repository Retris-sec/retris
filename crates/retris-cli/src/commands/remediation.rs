//! Unprivileged `retris-cli remediation` subcommands (TASK-015 AC7).
//!
//! Subcommands:
//!   remediation list --socket <path> [--state <state>] [--limit <n>] [--offset <n>] [--json]
//!   remediation show --socket <path> <id> [--json]
//!   remediation dry-run --socket <path> <id> [--json]
//!   remediation approve --socket <path> <id> [--reason <text>] [--json]
//!   remediation reject --socket <path> <id> [--reason <text>] [--json]
//!   remediation rollback --socket <path> <id> [--reason <text>] [--json]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use retris_core::{
    ack_message, decode_remediation_response, encode_remediation_request, validate_reason, Error,
    RemediationId, RemediationOp, RemediationRequest, RemediationResponse, RemediationState,
    RemediationWireItem, Result, ACK_OK, MAX_REMED_LIST_LIMIT, MAX_RESPONSE_BYTES,
};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemediationActionCmd {
    List {
        state_filter: u8,
        limit: u16,
        offset: u32,
    },
    Show {
        id: u64,
    },
    DryRun {
        id: u64,
    },
    Approve {
        id: u64,
        reason: String,
    },
    Reject {
        id: u64,
        reason: String,
    },
    Rollback {
        id: u64,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationArgs {
    pub socket: String,
    pub json: bool,
    pub action: RemediationActionCmd,
}

/// Pure argument parser for `retris-cli remediation ...` (no I/O).
pub fn parse_remediation_args(rest: &[String]) -> Result<RemediationArgs> {
    let Some((sub, tail)) = rest.split_first() else {
        return Err(Error::usage("invalid arguments"));
    };

    let mut socket = String::new();
    let mut reason: Option<String> = None;
    let mut state_filter: u8 = 0xFF;
    let mut limit: u16 = MAX_REMED_LIST_LIMIT;
    let mut offset: u32 = 0;
    let mut json = false;
    let mut positional_id: Option<u64> = None;

    let mut i = 0;
    while i < tail.len() {
        match tail[i].as_str() {
            "--json" => {
                json = true;
                i += 1;
            }
            "--socket" => {
                if i + 1 >= tail.len() || !socket.is_empty() {
                    return Err(Error::usage("invalid arguments"));
                }
                socket = tail[i + 1].clone();
                i += 2;
            }
            "--reason" => {
                if i + 1 >= tail.len() || reason.is_some() {
                    return Err(Error::usage("invalid arguments"));
                }
                let r = tail[i + 1].clone();
                if validate_reason(&r).is_err() {
                    return Err(Error::usage("invalid reason"));
                }
                reason = Some(r);
                i += 2;
            }
            "--state" => {
                if i + 1 >= tail.len() || sub != "list" {
                    return Err(Error::usage("invalid arguments"));
                }
                let st = RemediationState::parse(&tail[i + 1])
                    .ok_or_else(|| Error::usage("invalid state"))?;
                state_filter = st as u8;
                i += 2;
            }
            "--limit" => {
                if i + 1 >= tail.len() || sub != "list" {
                    return Err(Error::usage("invalid arguments"));
                }
                let n = tail[i + 1]
                    .parse::<u16>()
                    .map_err(|_| Error::usage("invalid limit"))?;
                if n == 0 || n > MAX_REMED_LIST_LIMIT {
                    return Err(Error::usage("invalid limit"));
                }
                limit = n;
                i += 2;
            }
            "--offset" => {
                if i + 1 >= tail.len() || sub != "list" {
                    return Err(Error::usage("invalid arguments"));
                }
                offset = tail[i + 1]
                    .parse::<u32>()
                    .map_err(|_| Error::usage("invalid offset"))?;
                i += 2;
            }
            val if !val.starts_with('-') && positional_id.is_none() && sub != "list" => {
                let raw = val
                    .parse::<u64>()
                    .map_err(|_| Error::usage("invalid remediation id"))?;
                let id = RemediationId::new(raw)?;
                positional_id = Some(id.get());
                i += 1;
            }
            _ => return Err(Error::usage("invalid arguments")),
        }
    }

    if socket.is_empty() {
        return Err(Error::usage("invalid arguments"));
    }

    let action = match sub.as_str() {
        "list" => RemediationActionCmd::List {
            state_filter,
            limit,
            offset,
        },
        "show" => RemediationActionCmd::Show {
            id: positional_id.ok_or_else(|| Error::usage("invalid arguments"))?,
        },
        "dry-run" => RemediationActionCmd::DryRun {
            id: positional_id.ok_or_else(|| Error::usage("invalid arguments"))?,
        },
        "approve" => RemediationActionCmd::Approve {
            id: positional_id.ok_or_else(|| Error::usage("invalid arguments"))?,
            reason: reason.unwrap_or_default(),
        },
        "reject" => RemediationActionCmd::Reject {
            id: positional_id.ok_or_else(|| Error::usage("invalid arguments"))?,
            reason: reason.unwrap_or_default(),
        },
        "rollback" => RemediationActionCmd::Rollback {
            id: positional_id.ok_or_else(|| Error::usage("invalid arguments"))?,
            reason: reason.unwrap_or_default(),
        },
        _ => return Err(Error::usage("invalid arguments")),
    };

    Ok(RemediationArgs {
        socket,
        json,
        action,
    })
}

pub fn run_remediation(args: &RemediationArgs) -> Result<()> {
    let op = match &args.action {
        RemediationActionCmd::List {
            state_filter,
            limit,
            offset,
        } => RemediationOp::List {
            state_filter: *state_filter,
            limit: *limit,
            offset: *offset,
        },
        RemediationActionCmd::Show { id } => RemediationOp::Show {
            remediation_id: *id,
        },
        RemediationActionCmd::DryRun { id } => RemediationOp::DryRun {
            remediation_id: *id,
        },
        RemediationActionCmd::Approve { id, reason } => RemediationOp::Approve {
            remediation_id: *id,
            reason: reason.clone(),
        },
        RemediationActionCmd::Reject { id, reason } => RemediationOp::Reject {
            remediation_id: *id,
            reason: reason.clone(),
        },
        RemediationActionCmd::Rollback { id, reason } => RemediationOp::Rollback {
            remediation_id: *id,
            reason: reason.clone(),
        },
    };

    let request_id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let req = RemediationRequest { request_id, op };
    let frame = encode_remediation_request(&req);

    let mut stream = UnixStream::connect(&args.socket)
        .map_err(|_| Error::internal("cannot connect to daemon socket"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    stream
        .write_all(&frame)
        .map_err(|_| Error::internal("cannot send request"))?;

    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|_| Error::internal("cannot read response"))?;
    let total = u32::from_be_bytes(len_buf) as usize;
    if total == 0 || 4 + total > MAX_RESPONSE_BYTES {
        return Err(Error::internal("invalid response"));
    }
    let mut resp_bytes = vec![0u8; 4 + total];
    resp_bytes[..4].copy_from_slice(&len_buf);
    stream
        .read_exact(&mut resp_bytes[4..])
        .map_err(|_| Error::internal("cannot read response"))?;

    let resp = decode_remediation_response(&resp_bytes)
        .map_err(|_| Error::internal("invalid response"))?;
    if resp.request_id != req.request_id {
        return Err(Error::internal("invalid response"));
    }

    if args.json {
        println!("{}", format_json(&resp));
    } else {
        println!("{}", format_text(&resp));
    }

    if resp.ack == ACK_OK {
        Ok(())
    } else {
        Err(Error::usage(ack_message(resp.ack)))
    }
}

fn state_name(v: u8) -> &'static str {
    RemediationState::from_u8(v).map_or("unknown", RemediationState::as_str)
}

fn proto_name(p: u8) -> &'static str {
    match p {
        6 => "tcp",
        17 => "udp",
        _ => "unknown",
    }
}

pub fn format_text(resp: &RemediationResponse) -> String {
    let mut out = format!(
        "status: {}\nitems: {}",
        ack_message(resp.ack),
        resp.items.len()
    );
    for item in &resp.items {
        out.push_str(&format!(
            "\n#{} state={} risk={} target={}/{}:{} timeout={}s vector={} evidence={}",
            item.id,
            state_name(item.state),
            item.risk_score,
            item.source,
            proto_name(item.protocol),
            item.port,
            item.duration_secs,
            item.vector,
            item.evidence
        ));
    }
    out
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            c if c.is_control() => out.push(' '),
            _ => out.push(c),
        }
    }
    out
}

fn format_item_json(item: &RemediationWireItem) -> String {
    format!(
        "{{\"id\":{},\"state\":\"{}\",\"risk_score\":{},\"source\":\"{}\",\"protocol\":\"{}\",\"port\":{},\"duration_secs\":{},\"vector\":\"{}\",\"evidence\":\"{}\"}}",
        item.id,
        state_name(item.state),
        item.risk_score,
        item.source,
        proto_name(item.protocol),
        item.port,
        item.duration_secs,
        json_escape(&item.vector),
        json_escape(&item.evidence),
    )
}

pub fn format_json(resp: &RemediationResponse) -> String {
    let items: Vec<String> = resp.items.iter().map(format_item_json).collect();
    format!(
        "{{\"status\":\"{}\",\"items\":[{}]}}",
        ack_message(resp.ack),
        items.join(",")
    )
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn remediation_parse_subcommands() {
        let list = parse_remediation_args(&[
            "list".into(),
            "--socket".into(),
            "/tmp/r.sock".into(),
            "--state".into(),
            "pending_approval".into(),
            "--limit".into(),
            "10".into(),
            "--json".into(),
        ])
        .expect("list");
        assert!(list.json);
        assert_eq!(
            list.action,
            RemediationActionCmd::List {
                state_filter: RemediationState::PendingApproval as u8,
                limit: 10,
                offset: 0,
            }
        );

        let approve = parse_remediation_args(&[
            "approve".into(),
            "42".into(),
            "--socket".into(),
            "/tmp/r.sock".into(),
            "--reason".into(),
            "confirmed ssh brute force".into(),
        ])
        .expect("approve");
        assert_eq!(
            approve.action,
            RemediationActionCmd::Approve {
                id: 42,
                reason: "confirmed ssh brute force".into(),
            }
        );

        assert!(parse_remediation_args(&[
            "approve".into(),
            "0".into(),
            "--socket".into(),
            "/tmp/r.sock".into()
        ])
        .is_err());
        assert!(parse_remediation_args(&[
            "show".into(),
            "abc".into(),
            "--socket".into(),
            "/tmp/r.sock".into()
        ])
        .is_err());
        assert!(parse_remediation_args(&[
            "list".into(),
            "--socket".into(),
            "/tmp/r.sock".into(),
            "--limit".into(),
            "21".into()
        ])
        .is_err());
    }

    #[test]
    fn remediation_json_formatting_escapes_quotes() {
        let resp = RemediationResponse {
            request_id: 1,
            ack: ACK_OK,
            items: vec![RemediationWireItem {
                id: 1,
                state: 0,
                risk_score: 80,
                source: Ipv4Addr::new(203, 0, 113, 1),
                protocol: 6,
                port: 22,
                duration_secs: 3600,
                vector: "policy\"a".into(),
                evidence: "ev\\b".into(),
            }],
        };
        let rendered = format_json(&resp);
        assert!(rendered.contains("policy\\\"a"));
        assert!(rendered.contains("ev\\\\b"));
    }
}
