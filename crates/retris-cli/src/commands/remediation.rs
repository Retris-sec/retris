//! Unprivileged `retris-cli remediation` subcommands (TASK-015 AC7).
//!
//! Subcommands:
//!   remediation list --socket <path> [--state <state>] [--limit <n>] [--offset <n>] [--json]
//!   remediation show --socket <path> <id> [--json]
//!   remediation dry-run --socket <path> <id> [--json]
//!   remediation approve --socket <path> <id> [--reason <text>] [--json]
//!   remediation reject --socket <path> <id> [--reason <text>] [--json]
//!   remediation rollback --socket <path> <id> [--reason <text>] [--json]
//!   remediation propose-patch --socket <path> --package <name>=<fixed_evr>... [--exposure-correlated] [--reason <text>] [--json]
//!
//! `list|show|dry-run|approve|reject|rollback` accept `--kind firewall|patch`
//! (default `firewall`) to address `PackagePatch` records (TASK-020).

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use retris_core::{
    ack_message, decode_remediation_response, encode_propose_patch_request,
    encode_remediation_request, validate_reason, ActionKind, Error, PatchProposal, PatchTarget,
    ProposePatchRequest, RemediationId, RemediationOp, RemediationRequest, RemediationResponse,
    RemediationState, RemediationWireItem, Result, ACK_OK, MAX_REMED_LIST_LIMIT,
    MAX_RESPONSE_BYTES,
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
    ProposePatch {
        proposal: PatchProposal,
        reason: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationArgs {
    pub socket: String,
    pub json: bool,
    pub kind: ActionKind,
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
    let mut kind = ActionKind::TemporaryFirewallBlock;
    let mut packages: Vec<PatchTarget> = Vec::new();
    let mut exposure_correlated = false;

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
            "--kind" => {
                if i + 1 >= tail.len() || sub == "propose-patch" {
                    return Err(Error::usage("invalid arguments"));
                }
                kind = match tail[i + 1].as_str() {
                    "firewall" => ActionKind::TemporaryFirewallBlock,
                    "patch" => ActionKind::PackagePatch,
                    _ => return Err(Error::usage("invalid arguments")),
                };
                i += 2;
            }
            "--package" => {
                if i + 1 >= tail.len() || sub != "propose-patch" {
                    return Err(Error::usage("invalid arguments"));
                }
                let (name, evr) = tail[i + 1]
                    .split_once('=')
                    .ok_or_else(|| Error::usage("invalid package"))?;
                packages.push(PatchTarget {
                    name: name.to_string(),
                    fixed_evr: evr.to_string(),
                });
                i += 2;
            }
            "--exposure-correlated" => {
                if sub != "propose-patch" {
                    return Err(Error::usage("invalid arguments"));
                }
                exposure_correlated = true;
                i += 1;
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
        "propose-patch" => RemediationActionCmd::ProposePatch {
            proposal: PatchProposal::new(packages, exposure_correlated)
                .map_err(|_| Error::usage("invalid patch proposal"))?,
            reason: reason.unwrap_or_default(),
        },
        _ => return Err(Error::usage("invalid arguments")),
    };
    if sub == "propose-patch" {
        kind = ActionKind::PackagePatch;
    }

    Ok(RemediationArgs {
        socket,
        json,
        kind,
        action,
    })
}

pub fn run_remediation(args: &RemediationArgs) -> Result<()> {
    let request_id = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(1);
    let frame = if let RemediationActionCmd::ProposePatch { proposal, reason } = &args.action {
        encode_propose_patch_request(&ProposePatchRequest {
            request_id,
            proposal: proposal.clone(),
            reason: reason.clone(),
        })
    } else {
        encode_remediation_request(&RemediationRequest {
            kind: args.kind,
            request_id,
            op: build_op(&args.action),
        })
    };
    exchange(args, request_id, &frame)
}

fn build_op(action: &RemediationActionCmd) -> RemediationOp {
    match action {
        RemediationActionCmd::ProposePatch { .. } => unreachable_op(),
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
    }
}

/// Placeholder op for the (never encoded) propose-patch arm of [`build_op`].
fn unreachable_op() -> RemediationOp {
    RemediationOp::Show { remediation_id: 1 }
}

fn read_timeout_for(args: &RemediationArgs) -> Duration {
    match (args.kind, &args.action) {
        (
            ActionKind::PackagePatch,
            RemediationActionCmd::Approve { .. }
            | RemediationActionCmd::Rollback { .. }
            | RemediationActionCmd::DryRun { .. },
        ) => Duration::from_secs(915),
        _ => Duration::from_secs(15),
    }
}

fn exchange(args: &RemediationArgs, request_id: u64, frame: &[u8]) -> Result<()> {
    let mut stream = UnixStream::connect(&args.socket)
        .map_err(|_| Error::internal("cannot connect to daemon socket"))?;
    let _ = stream.set_read_timeout(Some(read_timeout_for(args)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(15)));
    stream
        .write_all(frame)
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
    if resp.request_id != request_id {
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
        if item.vector == "package_patch" {
            out.push_str(&format!(
                "\n#{} state={} vector=package_patch evidence={}",
                item.id,
                state_name(item.state),
                item.evidence
            ));
            continue;
        }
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
    if item.vector == "package_patch" {
        return format!(
            "{{\"id\":{},\"state\":\"{}\",\"kind\":\"package_patch\",\"evidence\":\"{}\"}}",
            item.id,
            state_name(item.state),
            json_escape(&item.evidence),
        );
    }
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

    fn sv(a: &[&str]) -> Vec<String> {
        a.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn remediation_parse_propose_patch_and_kind() {
        let a = parse_remediation_args(&sv(&[
            "propose-patch",
            "--socket",
            "/tmp/s",
            "--package",
            "openssl=1:3.2.1-2.fc44",
            "--package",
            "curl=8.9.0-1.fc44",
            "--exposure-correlated",
            "--reason",
            "cve",
            "--json",
        ]))
        .unwrap();
        assert_eq!(a.kind, ActionKind::PackagePatch);
        match a.action {
            RemediationActionCmd::ProposePatch { proposal, reason } => {
                assert_eq!(proposal.names(), vec!["openssl", "curl"]);
                assert!(proposal.exposure_correlated);
                assert_eq!(reason, "cve");
            }
            other => panic!("{other:?}"),
        }
        let s = parse_remediation_args(&sv(&["show", "--socket", "/s", "--kind", "patch", "3"]))
            .unwrap();
        assert_eq!(s.kind, ActionKind::PackagePatch);
        let d = parse_remediation_args(&sv(&["show", "--socket", "/s", "3"])).unwrap();
        assert_eq!(d.kind, ActionKind::TemporaryFirewallBlock);
        for sub in ["approve", "reject", "rollback", "dry-run", "list"] {
            let mut v = vec![sub, "--socket", "/s", "--kind", "patch"];
            if sub != "list" {
                v.push("7");
            }
            assert_eq!(
                parse_remediation_args(&sv(&v)).unwrap().kind,
                ActionKind::PackagePatch
            );
        }
    }

    #[test]
    fn remediation_parse_propose_patch_rejects_bad_input() {
        let base = ["propose-patch", "--socket", "/s"];
        let with = |extra: &[&str]| {
            let mut v: Vec<&str> = base.to_vec();
            v.extend_from_slice(extra);
            parse_remediation_args(&sv(&v))
        };
        assert!(with(&[]).is_err());
        assert!(with(&["--package", "kernel-core=1.0-1"]).is_err());
        assert!(with(&["--package", "-rf=1.0-1"]).is_err());
        assert!(with(&["--package", "a;b=1.0-1"]).is_err());
        assert!(with(&["--package", "noequals"]).is_err());
        assert!(with(&["--package", "curl=1.0-1", "--kind", "patch"]).is_err());
        let many: Vec<String> = (0..11)
            .flat_map(|i| ["--package".to_string(), format!("p{i}=1.0-1")])
            .collect();
        let refs: Vec<&str> = many.iter().map(String::as_str).collect();
        assert!(with(&refs).is_err());
        // --package only valid for propose-patch
        assert!(parse_remediation_args(&sv(&[
            "show",
            "--socket",
            "/s",
            "--package",
            "a=1-1",
            "1"
        ]))
        .is_err());
    }

    #[test]
    fn remediation_patch_item_formatting() {
        let item = RemediationWireItem {
            id: 4,
            state: RemediationState::PendingApproval as u8,
            risk_score: 0,
            source: Ipv4Addr::UNSPECIFIED,
            protocol: 0,
            port: 0,
            duration_secs: 0,
            vector: "package_patch".into(),
            evidence: "pkgs=openssl>=1:3.2.1-2.fc44".into(),
        };
        let resp = RemediationResponse {
            request_id: 1,
            ack: ACK_OK,
            items: vec![item],
        };
        assert!(format_text(&resp).contains("#4 state=pending_approval vector=package_patch"));
        let j = format_json(&resp);
        assert!(j.contains("\"kind\":\"package_patch\""));
        assert!(!j.contains("source"));
    }

    #[test]
    fn remediation_propose_patch_round_trip_over_socket() {
        use std::os::unix::net::UnixListener;
        let path = std::env::temp_dir().join(format!("retris-cli-pp-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let srv = std::thread::spawn(move || {
            let (mut st, _) = listener.accept().unwrap();
            let mut len = [0u8; 4];
            st.read_exact(&mut len).unwrap();
            let mut frame = vec![0u8; 4 + u32::from_be_bytes(len) as usize];
            frame[..4].copy_from_slice(&len);
            st.read_exact(&mut frame[4..]).unwrap();
            let retris_core::IpcRequest::ProposePatch(req) =
                retris_core::decode_any_request(&frame).unwrap()
            else {
                panic!("expected ProposePatch");
            };
            assert_eq!(req.proposal.names(), vec!["curl"]);
            let resp = RemediationResponse {
                request_id: req.request_id,
                ack: ACK_OK,
                items: vec![],
            };
            st.write_all(&retris_core::encode_remediation_response(&resp))
                .unwrap();
        });
        let args = parse_remediation_args(&sv(&[
            "propose-patch",
            "--socket",
            path.to_str().unwrap(),
            "--package",
            "curl=8.9.0-1.fc44",
        ]))
        .unwrap();
        run_remediation(&args).unwrap();
        srv.join().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn remediation_patch_timeout_matches_helper_budget() {
        for sub in ["approve", "rollback", "dry-run"] {
            let a = parse_remediation_args(&sv(&[sub, "--socket", "/s", "--kind", "patch", "1"]))
                .unwrap();
            assert_eq!(read_timeout_for(&a), Duration::from_secs(915), "{sub}");
        }
        let fw = parse_remediation_args(&sv(&["approve", "--socket", "/s", "1"])).unwrap();
        assert_eq!(read_timeout_for(&fw), Duration::from_secs(15));
        let list =
            parse_remediation_args(&sv(&["list", "--socket", "/s", "--kind", "patch"])).unwrap();
        assert_eq!(read_timeout_for(&list), Duration::from_secs(15));
        let show = parse_remediation_args(&sv(&["show", "--socket", "/s", "--kind", "patch", "1"]))
            .unwrap();
        assert_eq!(read_timeout_for(&show), Duration::from_secs(15));
    }
}
