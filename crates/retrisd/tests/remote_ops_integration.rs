//! Integration tests for TASK-040 (`M5 v3` T3/T4 remote approval & verified remote ops).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use retris_core::cloud::{
    load_credentials, load_remote_ops_state, save_credentials, CloudCredentials, RemoteOpPayloadV1,
    RemoteOpStatus, RemotePatchTarget, SignedRemoteOpV1,
};
use retris_core::{DaemonConfig, JsonlEvent, RemediationState};
use retrisd::cloud_sync::{CloudAuditSink, CloudSyncConfig, CloudSyncHandle, CloudSyncWorker};
use retrisd::remediation::RemediationCoordinator;

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

const GOLDEN_PUB: &str = "0b47823e71095dd59be78ac271c576ef389f87b64561ab07cf9a4ebcd02d2041";
const TENANT_A: &str = "22222222-2222-4222-8222-222222222222";
const HOST_ID: &str = "44444444-4444-4444-8444-444444444444";
const SECRET_HEX: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
const NOW: u64 = 1_797_940_800; // 2026-12-22T12:00:00Z
const APPROVED_AT: &str = "2026-12-22T12:00:00Z";
const EXPIRES_AT: &str = "2026-12-22T12:15:00Z";

// Shared deterministic golden Ed25519 signatures generated from seed a1..c0.
// Used directly without adding ed25519-dalek as a dev-dependency of retrisd.
const GOLDEN_SIG_FW_BLOCK: &str = "ecc9a46c77a20865ebf10630af358a691326173d9f5688ae103d29b09a298cc144a579d2ea8ff779a10bf3d3774b20085e6a58986157f19d7d2f82fe5727c806";
const GOLDEN_SIG_FW_UNBLOCK: &str = "f306805e6521f05070fbe5b024463bded13c21181eaeb7c3ada2de7ba44c30f54abc0e9a32523f49d5adac206baf1212735a460b5208205902a7898d62ca0a0d";

#[derive(Default)]
struct MemAudit(Mutex<Vec<String>>);

impl CloudAuditSink for MemAudit {
    fn emit_jsonl(&self, event: &JsonlEvent) -> retris_core::Result<()> {
        self.0.lock().unwrap().push(event.event_type.clone());
        Ok(())
    }

    fn emit_raw_jsonl(&self, line: &str) -> retris_core::Result<()> {
        let v: serde_json::Value = serde_json::from_str(line).unwrap();
        let ev = v["event_type"].as_str().unwrap_or("").to_string();
        self.0.lock().unwrap().push(ev);
        Ok(())
    }
}

impl MemAudit {
    fn events(&self) -> Vec<String> {
        self.0.lock().unwrap().clone()
    }
}

struct Fx {
    dir: PathBuf,
    state_dir: PathBuf,
    proc_root: PathBuf,
    nft_stub: PathBuf,
    nft_state: PathBuf,
    nft_log: PathBuf,
    helper_stub: PathBuf,
    rpm_stub: PathBuf,
    df_stub: PathBuf,
    curl_log: PathBuf,
    remed_state: PathBuf,
    patch_state: PathBuf,
    rpm_ver_file: PathBuf,
}

impl Fx {
    fn new(label: &str) -> Self {
        let id = NEXT_ID.fetch_add(1, Ordering::Relaxed);
        let dir =
            std::env::temp_dir().join(format!("retrisd-t40-{label}-{}-{id}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let state_dir = dir.join("cloud");
        let proc_root = dir.join("proc");
        fs::create_dir_all(&state_dir).unwrap();
        fs::set_permissions(&state_dir, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir_all(proc_root.join("self")).unwrap();
        fs::create_dir_all(proc_root.join("net")).unwrap();
        fs::write(
            proc_root.join("self/status"),
            "Name:\tretrisd\nCapEff:\t0000000000001000\n",
        )
        .unwrap();
        for t in ["tcp", "tcp6", "udp", "udp6"] {
            fs::write(proc_root.join("net").join(t), "  sl  local_address\n").unwrap();
        }
        fs::write(proc_root.join("net/fib_trie"), "").unwrap();

        let nft_state = dir.join("nft.state");
        let nft_log = dir.join("nft.log");
        let nft_stub = dir.join("nft.sh");
        let nft_verify_fail = dir.join("nft.verify_fail");
        write_exec(
            &nft_stub,
            &format!(
                r#"echo "$*" >> "{log}"
case "$*" in
  "list table inet retris")
    echo "table inet retris {{ chain input {{ type filter hook input priority 0; policy accept; ip saddr . meta l4proto . th dport @blocked_pairs drop }} }}"
    exit 0 ;;
  "list set inet retris blocked_pairs")
    if [ -f "{vfail}" ]; then
      echo "table inet retris {{ set blocked_pairs {{ }} }}"
      exit 0
    fi
    if [ -f "{st}" ]; then
      echo "table inet retris {{ set blocked_pairs {{ elements = {{ $(cat "{st}") timeout 600s }} }} }}"
    else
      echo "table inet retris {{ set blocked_pairs {{ }} }}"
    fi
    exit 0 ;;
  "add element inet retris blocked_pairs"*)
    printf '203.0.113.10 . tcp . 22' > "{st}"
    exit 0 ;;
  "delete element inet retris blocked_pairs"*)
    rm -f "{st}"
    exit 0 ;;
  *)
    exit 0 ;;
esac"#,
                log = nft_log.display(),
                st = nft_state.display(),
                vfail = nft_verify_fail.display(),
            ),
        );

        let rpm_ver_file = dir.join("rpm.ver");
        fs::write(&rpm_ver_file, "1.0-1.fc44").unwrap();
        let rpm_stub = dir.join("rpm.sh");
        write_exec(
            &rpm_stub,
            &format!(
                r#"if [ "$1" = "-V" ]; then exit 0; fi
ver="$(cat "{ver}")"
echo "curl-$ver.x86_64|0:$ver""#,
                ver = rpm_ver_file.display()
            ),
        );

        let df_stub = dir.join("df.sh");
        write_exec(
            &df_stub,
            "echo 'Filesystem 1024-blocks Used Available Capacity Mounted on'\necho '/dev/vda1 1000000 100000 900000 10% /var'\necho '/dev/vda2 1000000 100000 900000 10% /usr'",
        );

        let helper_stub = dir.join("helper.sh");
        let helper_undo_fail = dir.join("helper.undo_fail");
        write_exec(
            &helper_stub,
            &format!(
                r#"case "$1" in
  dry-run) exit 0 ;;
  upgrade)
    echo "8.9.1-1.fc44" > "{ver}"
    echo "tx_id=42"
    exit 0 ;;
  needs-restarting)
    echo "reboot_required=1"
    exit 0 ;;
  undo)
    if [ -f "{uf}" ]; then exit 1; fi
    echo "1.0-1.fc44" > "{ver}"
    exit 0 ;;
  *) exit 1 ;;
esac"#,
                ver = rpm_ver_file.display(),
                uf = helper_undo_fail.display(),
            ),
        );

        let curl_log = dir.join("curl.log");
        let remed_state = dir.join("remediation.state");
        let patch_state = dir.join("patch.state");

        save_credentials(
            &state_dir,
            &CloudCredentials {
                api_base_url: "https://127.0.0.1:8443".into(),
                host_id: HOST_ID.into(),
                secret_hex: SECRET_HEX.into(),
                enabled: true,
                revoked: false,
                enrolled_utc: String::new(),
                last_sync_utc: String::new(),
                last_state_hash: String::new(),
            },
        )
        .unwrap();

        Self {
            dir,
            state_dir,
            proc_root,
            nft_stub,
            nft_state,
            nft_log,
            helper_stub,
            rpm_stub,
            df_stub,
            curl_log,
            remed_state,
            patch_state,
            rpm_ver_file,
        }
    }

    fn write_curl_script(&self, name: &str, body: &str) -> PathBuf {
        let p = self.dir.join(name);
        write_exec(&p, body);
        p
    }

    fn daemon_cfg(
        &self,
        curl: &Path,
        fw: bool,
        remed: bool,
        patch: bool,
        allow_ro: bool,
    ) -> DaemonConfig {
        DaemonConfig {
            scan_interval_secs: 30,
            rules_path: "/nonexistent/rules.yaml".into(),
            output_path: None,
            ipc_socket_path: None,
            firewall_control_enabled: fw,
            nft_path: Some(self.nft_stub.to_string_lossy().into_owned()),
            ssh_journal_enabled: false,
            journalctl_path: None,
            ssh_cursor_path: None,
            remediation_enabled: remed,
            remediation_state_path: Some(self.remed_state.to_string_lossy().into_owned()),
            remediation_verify_window_secs: 10,
            patch_remediation_enabled: patch,
            patch_state_path: Some(self.patch_state.to_string_lossy().into_owned()),
            patch_helper_path: Some(self.helper_stub.to_string_lossy().into_owned()),
            patch_rpm_path: Some(self.rpm_stub.to_string_lossy().into_owned()),
            patch_df_path: Some(self.df_stub.to_string_lossy().into_owned()),
            cloud_sync_enabled: true,
            cloud_sync_state_dir: Some(self.state_dir.to_string_lossy().into_owned()),
            cloud_sync_interval_secs: 3600,
            cloud_sync_curl_path: Some(curl.to_string_lossy().into_owned()),
            cloud_sync_timeout_secs: 5,
            cloud_sync_allow_localhost: true,
            allow_remote_policy: false,
            policy_signing_public_keys: Vec::new(),
            allow_remote_approval: allow_ro,
            remote_op_signing_public_keys: vec![GOLDEN_PUB.into()],
        }
    }
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

fn write_exec(path: &Path, body: &str) {
    fs::write(path, format!("#!/bin/sh\n{body}\n")).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
}

fn fw_block_env() -> String {
    serde_json::to_string(&SignedRemoteOpV1 {
        schema_version: 1,
        operation_id: "10000000-0000-4000-8000-000000000001".into(),
        tenant_id: TENANT_A.into(),
        target_host_id: HOST_ID.into(),
        nonce_hex: "00112233445566778899aabbccddeef1".into(),
        key_id: "remote-op-golden-key-1".into(),
        approved_at_utc: APPROVED_AT.into(),
        expires_at_utc: EXPIRES_AT.into(),
        payload: RemoteOpPayloadV1::TemporaryFirewallBlock {
            source: "203.0.113.10".into(),
            protocol: "tcp".into(),
            port: 22,
            duration_secs: 600,
        },
        signature_ed25519_hex: GOLDEN_SIG_FW_BLOCK.into(),
    })
    .unwrap()
}

fn fw_unblock_env() -> String {
    serde_json::to_string(&SignedRemoteOpV1 {
        schema_version: 1,
        operation_id: "10000000-0000-4000-8000-000000000002".into(),
        tenant_id: TENANT_A.into(),
        target_host_id: HOST_ID.into(),
        nonce_hex: "00112233445566778899aabbccddeef2".into(),
        key_id: "remote-op-golden-key-1".into(),
        approved_at_utc: APPROVED_AT.into(),
        expires_at_utc: EXPIRES_AT.into(),
        payload: RemoteOpPayloadV1::FirewallUnblock {
            source: "203.0.113.10".into(),
            protocol: "tcp".into(),
            port: 22,
        },
        signature_ed25519_hex: GOLDEN_SIG_FW_UNBLOCK.into(),
    })
    .unwrap()
}

#[test]
fn disabled_allow_remote_approval_makes_zero_http_calls() {
    let fx = Fx::new("disabled");
    let curl = fx.write_curl_script(
        "curl.sh",
        &format!(
            "echo \"$*\" >> '{}'\nprintf '\\n204'",
            fx.curl_log.display()
        ),
    );
    let mut worker = CloudSyncWorker::new(CloudSyncConfig::from(
        &fx.daemon_cfg(&curl, false, false, false, false),
    ));
    let audit: Arc<dyn CloudAuditSink> = Arc::new(MemAudit::default());
    worker.remote_ops_tick(NOW, &fx.proc_root, None, Some(&audit));
    assert!(!fx.curl_log.exists());
}

#[test]
fn double_opt_in_rejects_firewall_block_when_local_flag_off() {
    let fx = Fx::new("double-opt-in");
    let body_file = fx.dir.join("env.json");
    fs::write(&body_file, fw_block_env()).unwrap();
    let report_log = fx.dir.join("report.jsonl");
    let curl = fx.write_curl_script(
        "curl.sh",
        &format!(
            r#"if printf '%s' "$*" | grep -q '/report'; then
  cat >> "{rep}"
  echo "" >> "{rep}"
  printf '{{"accepted":true}}\n200'
else
  cat "{env}"
  printf '\n200'
fi"#,
            rep = report_log.display(),
            env = body_file.display()
        ),
    );
    // allow_remote_approval=true, remediation_enabled=true, BUT firewall_control_enabled=false
    let cfg = fx.daemon_cfg(&curl, false, true, false, true);
    let coord = Arc::new(Mutex::new(RemediationCoordinator::open(cfg.clone(), NOW)));
    let audit_raw = Arc::new(MemAudit::default());
    let audit: Arc<dyn CloudAuditSink> = audit_raw.clone();
    let mut worker = CloudSyncWorker::new(CloudSyncConfig::from(&cfg));
    worker.remote_ops_tick(NOW, &fx.proc_root, Some(&coord), Some(&audit));

    assert!(
        !fx.nft_log.exists(),
        "nft must never run when firewall_control_enabled=false"
    );
    let rep = fs::read_to_string(&report_log).unwrap();
    assert!(rep.contains("\"status\":\"rejected_by_agent\""));
    let st = load_remote_ops_state(&fx.state_dir).unwrap();
    assert_eq!(st.records.len(), 1);
    assert_eq!(st.records[0].status, RemoteOpStatus::RejectedByAgent);
    assert!(st.records[0].report_synced);
    assert!(audit_raw
        .events()
        .contains(&"remote_op_rejected".to_string()));
}

#[test]
fn firewall_block_verify_unblock_reconciliation_and_auto_rollback() {
    let fx = Fx::new("fw-lifecycle");
    let block_file = fx.dir.join("block.json");
    let unblock_file = fx.dir.join("unblock.json");
    fs::write(&block_file, fw_block_env()).unwrap();
    fs::write(&unblock_file, fw_unblock_env()).unwrap();
    let pull_file = fx.dir.join("pull.json");
    fs::write(&pull_file, fw_unblock_env()).unwrap();
    let report_log = fx.dir.join("reports.jsonl");
    let curl = fx.write_curl_script(
        "curl.sh",
        &format!(
            r#"if printf '%s' "$*" | grep -q '/report'; then
  cat >> "{rep}"
  echo "" >> "{rep}"
  printf '{{"accepted":true}}\n200'
else
  cat "{pull}"
  printf '\n200'
fi"#,
            rep = report_log.display(),
            pull = pull_file.display()
        ),
    );
    let cfg = fx.daemon_cfg(&curl, true, true, false, true);
    let coord = Arc::new(Mutex::new(RemediationCoordinator::open(cfg.clone(), NOW)));
    let audit: Arc<dyn CloudAuditSink> = Arc::new(MemAudit::default());
    let mut worker = CloudSyncWorker::new(CloudSyncConfig::from(&cfg));

    // 1. Unblock when element absent -> precheck_failed
    worker.remote_ops_tick(NOW, &fx.proc_root, Some(&coord), Some(&audit));
    let st1 = load_remote_ops_state(&fx.state_dir).unwrap();
    assert_eq!(st1.records[0].status, RemoteOpStatus::PrecheckFailed);
    assert!(st1.records[0].report_synced);

    // 2. Block when enabled -> verified & element present
    fs::write(&pull_file, fw_block_env()).unwrap();
    worker.remote_ops_tick(NOW + 1, &fx.proc_root, Some(&coord), Some(&audit));
    assert!(fx.nft_state.exists());
    let st2 = load_remote_ops_state(&fx.state_dir).unwrap();
    let block_rec = st2
        .records
        .iter()
        .find(|r| r.op_type == "temporary_firewall_block")
        .unwrap();
    assert_eq!(block_rec.status, RemoteOpStatus::Verified);

    // 3. Direct coordinator unblock removes element & reconciles remediation.state to RolledBack
    struct NoopAudit;
    impl retrisd::remediation::RemediationAuditSink for NoopAudit {
        fn emit_remediation(
            &mut self,
            _: &str,
            _: Option<u32>,
            _: u64,
            _: Option<&retris_core::BlockRequest>,
            _: &str,
        ) -> retris_core::Result<()> {
            Ok(())
        }
    }
    let out = coord.lock().unwrap().execute_remote_firewall_unblock(
        retris_core::BlockRequest {
            source: "203.0.113.10".parse().unwrap(),
            protocol: retris_core::BlockProtocol::Tcp,
            port: 22,
            duration_secs: 600,
        },
        "operator unblock",
        &fx.proc_root,
        NOW + 2,
        &mut NoopAudit,
    );
    assert_eq!(out.status, RemoteOpStatus::Verified);
    assert!(!fx.nft_state.exists());
    assert_eq!(
        coord.lock().unwrap().records()[0].state,
        RemediationState::RolledBack
    );

    // 4. Verify failure triggers auto-rollback
    fs::write(fx.dir.join("nft.verify_fail"), "1").unwrap();
    let rb_out = coord.lock().unwrap().execute_remote_firewall_block(
        retris_core::BlockRequest {
            source: "203.0.113.10".parse().unwrap(),
            protocol: retris_core::BlockProtocol::Tcp,
            port: 22,
            duration_secs: 600,
        },
        "verify fail test",
        &fx.proc_root,
        NOW + 3,
        &mut NoopAudit,
    );
    assert_eq!(rb_out.status, RemoteOpStatus::RolledBack);
    assert!(rb_out.rollback_triggered);
}

#[test]
fn patch_only_host_precheck_no_orphan_rollback_id_aliasing_and_rollback_failed() {
    let fx = Fx::new("patch-only");
    let curl = fx.write_curl_script("curl.sh", "printf '\\n204'");
    // Patch-only host: remediation_enabled = false, patch_remediation_enabled = true
    let cfg = fx.daemon_cfg(&curl, false, false, true, true);
    let mut coord = RemediationCoordinator::open(cfg.clone(), NOW);
    struct NoopAudit;
    impl retrisd::remediation::RemediationAuditSink for NoopAudit {
        fn emit_remediation(
            &mut self,
            _: &str,
            _: Option<u32>,
            _: u64,
            _: Option<&retris_core::BlockRequest>,
            _: &str,
        ) -> retris_core::Result<()> {
            Ok(())
        }
    }

    let proposal = retris_core::PatchProposal::new(
        vec![retris_core::PatchTarget {
            name: "curl".into(),
            fixed_evr: "8.9.1-1.fc44".into(),
        }],
        true,
    )
    .unwrap();
    let digest = retris_core::cloud::canonical_targets_sha256(&[RemotePatchTarget {
        name: "curl".into(),
        fixed_evr: "8.9.1-1.fc44".into(),
    }])
    .unwrap();

    // Precheck failure (already at fixed version) must NOT leave PendingApproval
    fs::write(&fx.rpm_ver_file, "8.9.1-1.fc44").unwrap();
    let pf =
        coord.execute_remote_package_patch(proposal.clone(), "precheck fail", NOW, &mut NoopAudit);
    assert_eq!(pf.status, RemoteOpStatus::PrecheckFailed);
    let pf_id = pf.local_remediation_id.unwrap();
    assert_eq!(
        coord
            .patch_records()
            .iter()
            .find(|r| r.id == pf_id)
            .unwrap()
            .state,
        RemediationState::Failed
    );

    // Upgrade succeeds -> Verified with advisory reboot_required=true
    fs::write(&fx.rpm_ver_file, "1.0-1.fc44").unwrap();
    let ok = coord.execute_remote_package_patch(proposal, "upgrade curl", NOW + 1, &mut NoopAudit);
    assert_eq!(ok.status, RemoteOpStatus::Verified);
    assert!(ok.reboot_required);
    let ok_id = ok.local_remediation_id.unwrap();

    // ID-aliasing attack (mismatched target digest) -> RejectedByAgent
    let alias_rej = coord.execute_remote_patch_rollback(
        ok_id,
        &"0".repeat(64),
        "alias",
        NOW + 2,
        &mut NoopAudit,
    );
    assert_eq!(alias_rej.status, RemoteOpStatus::RejectedByAgent);
    assert_eq!(
        fs::read_to_string(&fx.rpm_ver_file).unwrap().trim(),
        "8.9.1-1.fc44"
    );

    // Undo failure -> honest RollbackFailed, reboot_required=false
    fs::write(fx.dir.join("helper.undo_fail"), "1").unwrap();
    let rf =
        coord.execute_remote_patch_rollback(ok_id, &digest, "rb fail", NOW + 3, &mut NoopAudit);
    assert_eq!(rf.status, RemoteOpStatus::RollbackFailed);
    assert!(rf.rollback_triggered);
    assert!(!rf.reboot_required);

    // Retry on terminal RollbackFailed is rejected.
    let retry_rb =
        coord.execute_remote_patch_rollback(ok_id, &digest, "retry", NOW + 4, &mut NoopAudit);
    assert_eq!(retry_rb.status, RemoteOpStatus::RejectedByAgent);

    // Separate verified patch rolls back cleanly to RolledBack.
    fs::remove_file(fx.dir.join("helper.undo_fail")).unwrap();
    fs::write(&fx.rpm_ver_file, "1.0-1.fc44").unwrap();
    let proposal2 = retris_core::PatchProposal::new(
        vec![retris_core::PatchTarget {
            name: "curl".into(),
            fixed_evr: "8.9.1-1.fc44".into(),
        }],
        true,
    )
    .unwrap();
    let ok2 =
        coord.execute_remote_package_patch(proposal2, "upgrade curl 2", NOW + 5, &mut NoopAudit);
    assert_eq!(ok2.status, RemoteOpStatus::Verified);
    let ok2_id = ok2.local_remediation_id.unwrap();
    let rb = coord.execute_remote_patch_rollback(ok2_id, &digest, "rb ok", NOW + 6, &mut NoopAudit);
    assert_eq!(rb.status, RemoteOpStatus::RolledBack);
    assert_eq!(
        fs::read_to_string(&fx.rpm_ver_file).unwrap().trim(),
        "1.0-1.fc44"
    );
}

#[test]
fn crash_recovery_409_cancelled_reconcile_401_revoke_and_independent_cadence() {
    let fx = Fx::new("recovery-cadence");
    // Seed a crashed `claimed` record in remote-ops.state
    let state_json = r#"{"schema_version":1,"pinned_tenant_id":"22222222-2222-4222-8222-222222222222","records":[{"operation_id":"10000000-0000-4000-8000-000000000077","nonce_hex":"00112233445566778899aabbccddee77","envelope_hash_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","op_type":"firewall_unblock","approved_at_utc":"2026-12-22T12:00:00Z","expires_at_utc":"2026-12-22T12:15:00Z","status":"claimed","local_remediation_id":null,"target_targets_sha256":null,"rollback_triggered":false,"reboot_required":false,"summary":"claimed","updated_at_utc":"2026-12-22T12:00:00Z","report_synced":false}]}"#;
    let st_path = fx.state_dir.join("remote-ops.state");
    fs::write(&st_path, state_json).unwrap();
    fs::set_permissions(&st_path, fs::Permissions::from_mode(0o600)).unwrap();

    // Return 409 on report (simulating cancelled op on cloud) and 204 on pull
    let curl = fx.write_curl_script(
        "curl.sh",
        &format!(
            r#"echo "$*" >> "{log}"
if printf '%s' "$*" | grep -q '/report'; then
  cat >/dev/null
  printf '{{"error":"invalid_status"}}\n409'
else
  printf '\n204'
fi"#,
            log = fx.curl_log.display()
        ),
    );
    let cfg = fx.daemon_cfg(&curl, false, false, false, true);
    let shutdown = Arc::new(AtomicBool::new(false));
    let scan_atomic = Arc::new(AtomicU64::new(30));
    let audit_raw = Arc::new(MemAudit::default());
    let audit: Arc<dyn CloudAuditSink> = audit_raw.clone();

    // Independent cadence: even with cloud_sync_interval_secs=3600 and ZERO scan snapshots,
    // CloudSyncHandle runs crash recovery + report retry + pull immediately.
    let handle = CloudSyncHandle::start(
        &cfg,
        shutdown.clone(),
        scan_atomic,
        None,
        Some(audit),
        fx.proc_root.clone(),
    )
    .unwrap();
    std::thread::sleep(Duration::from_millis(400));
    shutdown.store(true, Ordering::SeqCst);
    handle.stop();

    let st = load_remote_ops_state(&fx.state_dir).unwrap();
    assert_eq!(st.records[0].status, RemoteOpStatus::Failed);
    assert!(
        st.records[0].report_synced,
        "409 must mark report_synced=true"
    );
    assert!(audit_raw.events().contains(&"remote_op_failed".to_string()));
    let logged = fs::read_to_string(&fx.curl_log).unwrap();
    assert!(logged.contains("/v1/agent/remote-ops/10000000-0000-4000-8000-000000000077/report"));
    assert!(logged.contains("/v1/agent/remote-ops"));

    // 401 revocation halts worker & marks credentials revoked
    let curl_401 =
        fx.write_curl_script("curl-401.sh", "printf '{\"error\":\"unauthorized\"}\\n401'");
    let mut w = CloudSyncWorker::new(CloudSyncConfig::from(
        &fx.daemon_cfg(&curl_401, false, false, false, true),
    ));
    w.remote_ops_tick(NOW, &fx.proc_root, None, None);
    assert!(w.is_revoked());
    assert!(load_credentials(&fx.state_dir).unwrap().unwrap().revoked);
}

#[test]
fn stale_clock_after_long_execution_uses_fresh_hmac_timestamp_and_retries_rotate() {
    let fx = Fx::new("fresh-clock-rr");
    let body_file = fx.dir.join("block.json");
    fs::write(&body_file, fw_block_env()).unwrap();
    let args_log = fx.dir.join("report_args.log");
    let curl = fx.write_curl_script(
        "curl.sh",
        &format!(
            r#"if printf '%s' "$*" | grep -q '/report'; then
  printf '%s\n---\n' "$*" >> "{log}"
  cat >/dev/null
  printf '{{"error":"err"}}\n500'
else
  cat "{env}"
  printf '\n200'
fi"#,
            log = args_log.display(),
            env = body_file.display()
        ),
    );
    let cfg = fx.daemon_cfg(&curl, true, true, false, true);
    let coord = Arc::new(Mutex::new(RemediationCoordinator::open(cfg.clone(), NOW)));
    let clock = Arc::new(AtomicU64::new(NOW));
    let clock_audit = clock.clone();

    struct AdvancingAudit(Arc<AtomicU64>);
    impl CloudAuditSink for AdvancingAudit {
        fn emit_jsonl(&self, _: &JsonlEvent) -> retris_core::Result<()> {
            // Simulate a 400s execution (> 300s HMAC skew window).
            self.0.store(NOW + 400, Ordering::SeqCst);
            Ok(())
        }
        fn emit_raw_jsonl(&self, _: &str) -> retris_core::Result<()> {
            Ok(())
        }
    }

    let audit: Arc<dyn CloudAuditSink> = Arc::new(AdvancingAudit(clock_audit));
    let mut worker = CloudSyncWorker::new(CloudSyncConfig::from(&cfg));
    worker.remote_ops_tick_with_clock(
        || clock.load(Ordering::SeqCst),
        &fx.proc_root,
        Some(&coord),
        Some(&audit),
    );
    let logged = fs::read_to_string(&args_log).unwrap();
    assert!(
        logged.contains(&format!("X-Retris-Timestamp: {}", NOW + 400)),
        "post-exec report must use fresh timestamp, got: {logged}"
    );

    // P2-2: 3 persistent unsynced records rotate round-robin instead of starving #3.
    let state_3 = r#"{"schema_version":1,"pinned_tenant_id":"22222222-2222-4222-8222-222222222222","records":[{"operation_id":"10000000-0000-4000-8000-0000000000a1","nonce_hex":"00112233445566778899aabbccddeea1","envelope_hash_sha256":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","op_type":"firewall_unblock","approved_at_utc":"2026-12-22T12:00:00Z","expires_at_utc":"2026-12-22T12:15:00Z","status":"failed","local_remediation_id":null,"target_targets_sha256":null,"rollback_triggered":false,"reboot_required":false,"summary":"s1","updated_at_utc":"2026-12-22T12:00:00Z","report_synced":false},{"operation_id":"10000000-0000-4000-8000-0000000000a2","nonce_hex":"00112233445566778899aabbccddeea2","envelope_hash_sha256":"bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb","op_type":"firewall_unblock","approved_at_utc":"2026-12-22T12:00:00Z","expires_at_utc":"2026-12-22T12:15:00Z","status":"failed","local_remediation_id":null,"target_targets_sha256":null,"rollback_triggered":false,"reboot_required":false,"summary":"s2","updated_at_utc":"2026-12-22T12:00:00Z","report_synced":false},{"operation_id":"10000000-0000-4000-8000-0000000000a3","nonce_hex":"00112233445566778899aabbccddeea3","envelope_hash_sha256":"cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc","op_type":"firewall_unblock","approved_at_utc":"2026-12-22T12:00:00Z","expires_at_utc":"2026-12-22T12:15:00Z","status":"failed","local_remediation_id":null,"target_targets_sha256":null,"rollback_triggered":false,"reboot_required":false,"summary":"s3","updated_at_utc":"2026-12-22T12:00:00Z","report_synced":false}]}"#;
    let st_path = fx.state_dir.join("remote-ops.state");
    fs::write(&st_path, state_3).unwrap();
    fs::set_permissions(&st_path, fs::Permissions::from_mode(0o600)).unwrap();
    let _ = fs::remove_file(&args_log);
    let curl_500 = fx.write_curl_script(
        "curl500.sh",
        &format!(
            r#"if printf '%s' "$*" | grep -q '/report'; then
  printf '%s\n' "$*" >> "{log}"
  cat >/dev/null
  printf '{{"error":"err"}}\n500'
else
  printf '\n204'
fi"#,
            log = args_log.display()
        ),
    );
    let mut w2 = CloudSyncWorker::new(CloudSyncConfig::from(
        &fx.daemon_cfg(&curl_500, false, false, false, true),
    ));
    w2.remote_ops_tick(NOW, &fx.proc_root, None, None);
    let pass1 = fs::read_to_string(&args_log).unwrap();
    assert!(pass1.contains("0000000000a1"));
    assert!(pass1.contains("0000000000a2"));
    assert!(!pass1.contains("0000000000a3"));

    let _ = fs::remove_file(&args_log);
    w2.remote_ops_tick(NOW + 60, &fx.proc_root, None, None);
    let pass2 = fs::read_to_string(&args_log).unwrap();
    assert!(
        pass2.contains("0000000000a3"),
        "round-robin must reach #3, got: {pass2}"
    );

    // P3-1: load_remote_ops_state on missing dir does NOT create dir or lockfile.
    let missing_dir = fx.dir.join("nonexistent-ro-dir");
    assert_eq!(
        load_remote_ops_state(&missing_dir).unwrap().records.len(),
        0
    );
    assert!(!missing_dir.exists());
}
