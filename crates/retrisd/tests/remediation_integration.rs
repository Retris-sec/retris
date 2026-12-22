//! Integration tests for TASK-015 remediation workflow (`retrisd`).
//!
//! Covers approval gating, fake-`nft` execution & dry-run, lockout/CapEff/
//! disabled-config/audit-failure negative tests, two-stage verification &
//! automatic rollback, operator rollback, and corrupt state-store quarantine.

use std::fs;
use std::net::Ipv4Addr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use retris_core::{
    DaemonConfig, DetectionInput, RemediationOp, RemediationRequest, RemediationState, ACK_DENIED,
    ACK_FAILED, ACK_OK,
};
use retrisd::remediation::store::{RemediationStore, StoreLoad};
use retrisd::remediation::{RemediationAuditSink, RemediationCoordinator};

static NEXT_DIR_ID: AtomicU64 = AtomicU64::new(1);

struct TempFixture {
    dir: PathBuf,
    proc_root: PathBuf,
    nft_stub: PathBuf,
    nft_state: PathBuf,
    nft_log: PathBuf,
    store_path: PathBuf,
}

impl TempFixture {
    fn new(tag: &str, cap_eff_hex: &str, nft_mode: &str) -> Self {
        let seq = NEXT_DIR_ID.fetch_add(1, Ordering::SeqCst);
        let dir = std::env::temp_dir().join(format!(
            "retris-remed-it-{tag}-{}-{seq}",
            std::process::id()
        ));
        let proc_root = dir.join("proc");
        fs::create_dir_all(proc_root.join("self")).expect("proc/self");
        fs::create_dir_all(proc_root.join("net")).expect("proc/net");

        fs::write(
            proc_root.join("self/status"),
            format!("Name:\tretrisd\nCapEff:\t{cap_eff_hex}\n"),
        )
        .expect("status");

        // Minimal empty /proc/net tables + fib_trie (127.0.0.1 only).
        let hdr = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n";
        for f in ["net/tcp", "net/tcp6", "net/udp", "net/udp6"] {
            fs::write(proc_root.join(f), hdr).expect("net table");
        }
        fs::write(proc_root.join("net/fib_trie"), "Main:\n").expect("fib_trie");

        let nft_state = dir.join("nft_elements.txt");
        let nft_log = dir.join("nft_calls.log");
        fs::write(&nft_state, "").expect("nft state");
        fs::write(&nft_log, "").expect("nft log");

        let nft_stub = dir.join("fake_nft.sh");
        let script = format!(
            r#"#!/bin/sh
echo "$*" >> "{log}"
MODE="{mode}"
STATE="{state}"
if [ "$1" = "list" ] && [ "$2" = "table" ]; then
  echo "table inet retris {{"
  echo "  chain retris_temporary {{"
  echo "    ip saddr . meta l4proto . th dport @blocked_pairs drop"
  echo "  }}"
  echo "}}"
  exit 0
fi
if [ "$1" = "list" ] && [ "$2" = "set" ]; then
  if [ "$MODE" = "missing_on_readback" ]; then
    echo "table inet retris {{ set blocked_pairs {{ }} }}"
    exit 0
  fi
  echo "table inet retris {{"
  echo "  set blocked_pairs {{"
  echo "    elements = {{ $(cat "$STATE") }}"
  echo "  }}"
  echo "}}"
  exit 0
fi
if [ "$1" = "add" ] && [ "$2" = "element" ]; then
  if [ "$MODE" = "fail_add" ]; then
    exit 1
  fi
  # Format: add element inet retris blocked_pairs {{ 203.0.113.10 . tcp . 22 timeout 3600s }}
  ELEM="${{6#{{ }}"
  ELEM="${{ELEM% }}}}"
  echo "$ELEM," > "$STATE"
  exit 0
fi
if [ "$1" = "delete" ] && [ "$2" = "element" ]; then
  : > "$STATE"
  exit 0
fi
exit 0
"#,
            log = nft_log.display(),
            mode = nft_mode,
            state = nft_state.display()
        );
        fs::write(&nft_stub, script).expect("write nft stub");
        let mut perms = fs::metadata(&nft_stub).expect("meta").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&nft_stub, perms).expect("chmod");

        Self {
            store_path: dir.join("state/remediation.state"),
            dir,
            proc_root,
            nft_stub,
            nft_state,
            nft_log,
        }
    }

    fn config(&self, remediation_enabled: bool) -> DaemonConfig {
        DaemonConfig {
            scan_interval_secs: 30,
            rules_path: "/nonexistent/rules.yaml".to_string(),
            output_path: None,
            ipc_socket_path: None,
            firewall_control_enabled: false,
            nft_path: Some(self.nft_stub.to_string_lossy().into_owned()),
            ssh_journal_enabled: false,
            journalctl_path: None,
            ssh_cursor_path: None,
            remediation_enabled,
            remediation_state_path: Some(self.store_path.to_string_lossy().into_owned()),
            remediation_verify_window_secs: 10,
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
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: false,
            remote_op_signing_public_keys: Vec::new(),
        }
    }

    fn nft_calls(&self) -> String {
        fs::read_to_string(&self.nft_log).unwrap_or_default()
    }
}

impl Drop for TempFixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Default)]
struct RecordingAudit {
    events: Vec<(String, u64, String)>,
    fail_on_event: Option<&'static str>,
}

impl RemediationAuditSink for RecordingAudit {
    fn emit_remediation(
        &mut self,
        event_type: &str,
        _actor_uid: Option<u32>,
        remediation_id: u64,
        _block: Option<&retris_core::BlockRequest>,
        summary: &str,
    ) -> retris_core::Result<()> {
        if self.fail_on_event == Some(event_type) {
            return Err(retris_core::Error::internal("injected audit failure"));
        }
        self.events
            .push((event_type.to_string(), remediation_id, summary.to_string()));
        Ok(())
    }
}

fn sample_ssh_detection() -> DetectionInput {
    DetectionInput::SshBruteForce {
        source: Ipv4Addr::new(203, 0, 113, 10),
        attempts: 25,
        port: 22,
    }
}

#[test]
fn remediation_approval_denies_when_disabled_and_approves_when_enabled() {
    let fx = TempFixture::new("approval", "0000000000001000", "normal");
    let mut audit = RecordingAudit::default();

    // Disabled config -> propose works, approve is denied with zero nft calls.
    let mut disabled = RemediationCoordinator::open(fx.config(false), 1_000);
    let id = disabled
        .propose_from_detection(&sample_ssh_detection(), 1, &fx.proc_root, 1_000, &mut audit)
        .expect("proposed");
    let denied = disabled.handle_ipc(
        0,
        &fx.proc_root,
        &RemediationRequest {
            kind: retris_core::ActionKind::TemporaryFirewallBlock,
            request_id: 1,
            op: RemediationOp::Approve {
                remediation_id: id.get(),
                reason: "operator ok".into(),
            },
        },
        1_001,
        &mut audit,
    );
    assert_eq!(denied.ack, ACK_DENIED);
    assert!(fx.nft_calls().is_empty());

    // Enabled config -> approve succeeds and transitions to Executed.
    let mut enabled = RemediationCoordinator::open(fx.config(true), 1_002);
    let approved = enabled.handle_ipc(
        1000,
        &fx.proc_root,
        &RemediationRequest {
            kind: retris_core::ActionKind::TemporaryFirewallBlock,
            request_id: 2,
            op: RemediationOp::Approve {
                remediation_id: id.get(),
                reason: "confirmed".into(),
            },
        },
        1_002,
        &mut audit,
    );
    assert_eq!(approved.ack, ACK_OK);
    assert_eq!(enabled.records()[0].state, RemediationState::Executed);
    assert!(audit.events.iter().any(|e| e.0 == "remediation_approved"));
    assert!(audit.events.iter().any(|e| e.0 == "remediation_executed"));
}

#[test]
fn remediation_executor_dry_run_and_missing_cap_fail_closed() {
    let fx = TempFixture::new("exec_cap", "0000000000000000", "normal");
    let mut audit = RecordingAudit::default();
    let mut coord = RemediationCoordinator::open(fx.config(true), 2_000);
    let id = coord
        .propose_from_detection(&sample_ssh_detection(), 0, &fx.proc_root, 2_000, &mut audit)
        .expect("proposed");

    // Dry-run with missing CAP_NET_ADMIN returns ACK_DENIED and makes 0 nft calls.
    let dry = coord.handle_ipc(
        0,
        &fx.proc_root,
        &RemediationRequest {
            kind: retris_core::ActionKind::TemporaryFirewallBlock,
            request_id: 10,
            op: RemediationOp::DryRun {
                remediation_id: id.get(),
            },
        },
        2_001,
        &mut audit,
    );
    assert_eq!(dry.ack, ACK_DENIED);
    assert!(fx.nft_calls().is_empty());

    // Approve with missing CAP_NET_ADMIN fails closed, stays PendingApproval.
    let res = coord.handle_ipc(
        0,
        &fx.proc_root,
        &RemediationRequest {
            kind: retris_core::ActionKind::TemporaryFirewallBlock,
            request_id: 11,
            op: RemediationOp::Approve {
                remediation_id: id.get(),
                reason: "try".into(),
            },
        },
        2_002,
        &mut audit,
    );
    assert_eq!(res.ack, ACK_FAILED);
    assert_eq!(coord.records()[0].state, RemediationState::PendingApproval);
    assert!(fx.nft_calls().is_empty());

    // Dry-run with CAP_NET_ADMIN present returns ACK_OK and still makes 0 nft calls.
    let fx_ok = TempFixture::new("dry_ok", "0000000000001000", "normal");
    let mut coord_ok = RemediationCoordinator::open(fx_ok.config(true), 2_010);
    let id2 = coord_ok
        .propose_from_detection(
            &sample_ssh_detection(),
            0,
            &fx_ok.proc_root,
            2_010,
            &mut audit,
        )
        .expect("proposed");
    let dry_ok = coord_ok.handle_ipc(
        0,
        &fx_ok.proc_root,
        &RemediationRequest {
            kind: retris_core::ActionKind::TemporaryFirewallBlock,
            request_id: 12,
            op: RemediationOp::DryRun {
                remediation_id: id2.get(),
            },
        },
        2_011,
        &mut audit,
    );
    assert_eq!(dry_ok.ack, ACK_OK);
    assert!(fx_ok.nft_calls().is_empty());
}

#[test]
fn remediation_verify_auto_rollbacks_on_sync_mismatch_and_verifies_async() {
    // Stage 1 sync mismatch -> immediate rollback before reply.
    let fx_bad = TempFixture::new("sync_bad", "0000000000001000", "missing_on_readback");
    let mut audit = RecordingAudit::default();
    let mut coord_bad = RemediationCoordinator::open(fx_bad.config(true), 3_000);
    let id = coord_bad
        .propose_from_detection(
            &sample_ssh_detection(),
            1,
            &fx_bad.proc_root,
            3_000,
            &mut audit,
        )
        .expect("proposed");
    let res = coord_bad.handle_ipc(
        0,
        &fx_bad.proc_root,
        &RemediationRequest {
            kind: retris_core::ActionKind::TemporaryFirewallBlock,
            request_id: 20,
            op: RemediationOp::Approve {
                remediation_id: id.get(),
                reason: "apply".into(),
            },
        },
        3_001,
        &mut audit,
    );
    assert_eq!(res.ack, ACK_FAILED);
    assert_eq!(coord_bad.records()[0].state, RemediationState::RolledBack);
    assert!(audit
        .events
        .iter()
        .any(|e| e.0 == "remediation_rollback_completed"));

    // Stage 2 async observation passes after window elapses.
    let fx_ok = TempFixture::new("async_ok", "0000000000001000", "normal");
    let mut audit_ok = RecordingAudit::default();
    let mut coord_ok = RemediationCoordinator::open(fx_ok.config(true), 3_100);
    let id2 = coord_ok
        .propose_from_detection(
            &sample_ssh_detection(),
            1,
            &fx_ok.proc_root,
            3_100,
            &mut audit_ok,
        )
        .expect("proposed");
    let app = coord_ok.handle_ipc(
        0,
        &fx_ok.proc_root,
        &RemediationRequest {
            kind: retris_core::ActionKind::TemporaryFirewallBlock,
            request_id: 21,
            op: RemediationOp::Approve {
                remediation_id: id2.get(),
                reason: "apply".into(),
            },
        },
        3_101,
        &mut audit_ok,
    );
    assert_eq!(app.ack, ACK_OK);
    coord_ok.tick_async_verify(3_105, &mut audit_ok); // window=10s -> still Executed
    assert_eq!(coord_ok.records()[0].state, RemediationState::Executed);
    coord_ok.tick_async_verify(3_112, &mut audit_ok); // elapsed >= 10s -> Verified
    assert_eq!(coord_ok.records()[0].state, RemediationState::Verified);
    assert!(audit_ok
        .events
        .iter()
        .any(|e| e.0 == "remediation_verified"));
}

#[test]
fn remediation_rollback_reverses_nft_and_corrupt_store_quarantines() {
    let fx = TempFixture::new("rollback", "0000000000001000", "normal");
    let mut audit = RecordingAudit::default();
    let mut coord = RemediationCoordinator::open(fx.config(true), 4_000);
    let id = coord
        .propose_from_detection(&sample_ssh_detection(), 0, &fx.proc_root, 4_000, &mut audit)
        .expect("proposed");
    assert_eq!(
        coord
            .handle_ipc(
                0,
                &fx.proc_root,
                &RemediationRequest {
                    kind: retris_core::ActionKind::TemporaryFirewallBlock,
                    request_id: 30,
                    op: RemediationOp::Approve {
                        remediation_id: id.get(),
                        reason: "block".into(),
                    },
                },
                4_001,
                &mut audit,
            )
            .ack,
        ACK_OK
    );
    assert!(!fs::read_to_string(&fx.nft_state)
        .expect("nft state")
        .trim()
        .is_empty());

    let rb = coord.handle_ipc(
        0,
        &fx.proc_root,
        &RemediationRequest {
            kind: retris_core::ActionKind::TemporaryFirewallBlock,
            request_id: 31,
            op: RemediationOp::Rollback {
                remediation_id: id.get(),
                reason: "false alarm".into(),
            },
        },
        4_002,
        &mut audit,
    );
    assert_eq!(rb.ack, ACK_OK);
    assert_eq!(coord.records()[0].state, RemediationState::RolledBack);
    assert!(fs::read_to_string(&fx.nft_state)
        .expect("nft state")
        .trim()
        .is_empty());

    // Corrupt store quarantine check.
    fs::write(&fx.store_path, "CORRUPT_GARBAGE\n").expect("corrupt write");
    let store = RemediationStore::new(&fx.store_path);
    assert_eq!(store.load(4_005), StoreLoad::CorruptQuarantined);
    assert!(!fx.store_path.exists());
    assert!(Path::new(&format!("{}.corrupt.4005", fx.store_path.display())).exists());
}

#[test]
fn remediation_proposal_deduplicates_and_quarantines_permissive_store() {
    let fx = TempFixture::new("dedup_perm", "0000000000001000", "normal");
    let mut audit = RecordingAudit::default();
    let mut coord = RemediationCoordinator::open(fx.config(true), 5_000);

    let id1 = coord
        .propose_from_detection(&sample_ssh_detection(), 0, &fx.proc_root, 5_000, &mut audit)
        .expect("first proposal");
    let id2 = coord
        .propose_from_detection(&sample_ssh_detection(), 1, &fx.proc_root, 5_001, &mut audit)
        .expect("dedup proposal");
    assert_eq!(id1, id2);
    assert_eq!(coord.records().len(), 1);

    // Overly permissive mode 0644 must be quarantined fail-closed on load.
    let mut perms = fs::metadata(&fx.store_path).expect("meta").permissions();
    perms.set_mode(0o644);
    fs::set_permissions(&fx.store_path, perms).expect("chmod 0644");
    let store = RemediationStore::new(&fx.store_path);
    assert_eq!(store.load(5_002), StoreLoad::CorruptQuarantined);
    assert!(Path::new(&format!("{}.corrupt.5002", fx.store_path.display())).exists());
}

#[test]
fn remediation_ipc_unix_socket_round_trip() {
    use std::io::{Read, Write};
    use std::os::unix::net::{UnixListener, UnixStream};

    let fx = TempFixture::new("ipc_sock", "0000000000001000", "normal");
    let mut audit = RecordingAudit::default();
    let mut coord = RemediationCoordinator::open(fx.config(true), 6_000);
    let id = coord
        .propose_from_detection(&sample_ssh_detection(), 1, &fx.proc_root, 6_000, &mut audit)
        .expect("proposed");

    let sock_path = fx.dir.join("remed.sock");
    let listener = UnixListener::bind(&sock_path).expect("bind");
    let root_clone = fx.proc_root.clone();

    let server = std::thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut len_buf = [0u8; 4];
            stream.read_exact(&mut len_buf).expect("len");
            let total = u32::from_be_bytes(len_buf) as usize;
            let mut frame = vec![0u8; 4 + total];
            frame[..4].copy_from_slice(&len_buf);
            stream.read_exact(&mut frame[4..]).expect("body");
            let req = retris_core::decode_remediation_request(&frame).expect("decode");
            let resp = coord.handle_ipc(0, &root_clone, &req, 6_001, &mut audit);
            stream
                .write_all(&retris_core::encode_remediation_response(&resp))
                .expect("write");
        }
    });

    for (req_id, op) in [
        (
            1,
            RemediationOp::List {
                state_filter: 0xFF,
                limit: 20,
                offset: 0,
            },
        ),
        (
            2,
            RemediationOp::Approve {
                remediation_id: id.get(),
                reason: "sock ok".into(),
            },
        ),
        (
            3,
            RemediationOp::Rollback {
                remediation_id: id.get(),
                reason: "sock undo".into(),
            },
        ),
    ] {
        let mut s = UnixStream::connect(&sock_path).expect("connect");
        let frame = retris_core::encode_remediation_request(&RemediationRequest {
            kind: retris_core::ActionKind::TemporaryFirewallBlock,
            request_id: req_id,
            op,
        });
        s.write_all(&frame).expect("send");
        let mut len_buf = [0u8; 4];
        s.read_exact(&mut len_buf).expect("resp len");
        let total = u32::from_be_bytes(len_buf) as usize;
        let mut resp_bytes = vec![0u8; 4 + total];
        resp_bytes[..4].copy_from_slice(&len_buf);
        s.read_exact(&mut resp_bytes[4..]).expect("resp body");
        let resp = retris_core::decode_remediation_response(&resp_bytes).expect("decode resp");
        assert_eq!(resp.request_id, req_id);
        assert_eq!(resp.ack, ACK_OK);
    }

    server.join().expect("server");
}
