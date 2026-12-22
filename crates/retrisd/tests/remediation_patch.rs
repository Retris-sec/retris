//! Integration tests for TASK-020 `PackagePatch` remediation (`retrisd`).
//!
//! `rpm`, `df`, and `retris-patch-helper` are replaced by shell stubs; the
//! daemon never touches a real package manager.

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use retris_core::{
    ActionKind, DaemonConfig, PatchProposal, PatchTarget, ProposePatchRequest, RemediationOp,
    RemediationRequest, RemediationResponse, RemediationState, ACK_DENIED, ACK_FAILED, ACK_OK,
};
use retrisd::remediation::patch::{least_privilege_ok, PatchLoad, PatchStore};
use retrisd::remediation::{RemediationAuditSink, RemediationCoordinator};

static SEQ: AtomicU64 = AtomicU64::new(1);

struct Fx {
    dir: PathBuf,
}

impl Fx {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "retris-patch-it-{tag}-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::SeqCst)
        ));
        fs::create_dir_all(&dir).unwrap();
        let fx = Self { dir };
        // installed state (old) / state after upgrade (new)
        fx.w(
            "rpm_state",
            "openssl|openssl-1:3.2.0-1.fc44.x86_64|1:3.2.0-1.fc44\n",
        );
        fx.w(
            "rpm_state.old",
            "openssl|openssl-1:3.2.0-1.fc44.x86_64|1:3.2.0-1.fc44\n",
        );
        fx.w(
            "rpm_state.new",
            "openssl|openssl-1:3.2.1-2.fc44.x86_64|1:3.2.1-2.fc44\n",
        );
        fx.script(
            "rpm",
            r#"echo "rpm $*" >> LOG
if [ "$1" = "-V" ]; then
  [ -e DIR/rpmv_fail ] && exit 1
  exit 0
fi
if [ "$1" = "-q" ]; then
  name="$4"
  line=$(grep "^$name|" DIR/rpm_state)
  [ -z "$line" ] && exit 1
  echo "${line#*|}"
  exit 0
fi
exit 2"#,
        );
        fx.script(
            "df",
            r#"echo "Filesystem 1024-blocks Used Available Capacity Mounted on"
AV=999999999
[ -e DIR/low_space ] && AV=1000
echo "/dev/a 1 1 $AV 1% /var"
echo "/dev/a 1 1 $AV 1% /usr""#,
        );
        fx.script(
            "helper",
            r#"echo "helper $*" >> LOG
case "$1" in
  dry-run) [ -e DIR/dry_fail ] && exit 1; exit 0;;
  upgrade) [ -e DIR/upgrade_fail ] && exit 1; cp DIR/rpm_state.new DIR/rpm_state; echo tx_id=42; exit 0;;
  undo) [ -e DIR/undo_fail ] && exit 1; [ "$2" = "42" ] || exit 2; cp DIR/rpm_state.old DIR/rpm_state; exit 0;;
  needs-restarting) [ -e DIR/reboot ] && echo reboot_required=1 || echo reboot_required=0; exit 0;;
esac
exit 2"#,
        );
        fx
    }

    fn w(&self, name: &str, content: &str) {
        fs::write(self.dir.join(name), content).unwrap();
    }

    fn flag(&self, name: &str) {
        self.w(name, "");
    }

    fn script(&self, name: &str, body: &str) {
        let body = body
            .replace("DIR", &self.dir.display().to_string())
            .replace("LOG", &self.dir.join("calls.log").display().to_string());
        let p = self.dir.join(name);
        fs::write(&p, format!("#!/bin/sh\n{body}\n")).unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).unwrap();
    }

    fn calls(&self) -> String {
        fs::read_to_string(self.dir.join("calls.log")).unwrap_or_default()
    }

    fn state_path(&self) -> PathBuf {
        self.dir.join("state/patch.state")
    }

    fn config(&self, enabled: bool) -> DaemonConfig {
        DaemonConfig {
            scan_interval_secs: 30,
            rules_path: "/nonexistent/rules.yaml".into(),
            output_path: None,
            ipc_socket_path: None,
            firewall_control_enabled: false,
            nft_path: None,
            ssh_journal_enabled: false,
            journalctl_path: None,
            ssh_cursor_path: None,
            remediation_enabled: false,
            remediation_state_path: None,
            remediation_verify_window_secs: 10,
            patch_remediation_enabled: enabled,
            patch_state_path: Some(self.state_path().display().to_string()),
            patch_helper_path: Some(self.dir.join("helper").display().to_string()),
            patch_rpm_path: Some(self.dir.join("rpm").display().to_string()),
            patch_df_path: Some(self.dir.join("df").display().to_string()),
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
}

impl Drop for Fx {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.dir);
    }
}

#[derive(Default)]
struct Audit {
    events: Vec<String>,
    fail_on: Option<&'static str>,
}

impl RemediationAuditSink for Audit {
    fn emit_remediation(
        &mut self,
        event_type: &str,
        _actor: Option<u32>,
        _id: u64,
        _block: Option<&retris_core::BlockRequest>,
        _summary: &str,
    ) -> retris_core::Result<()> {
        if self.fail_on == Some(event_type) {
            return Err(retris_core::Error::internal("injected audit failure"));
        }
        self.events.push(event_type.to_string());
        Ok(())
    }
}

fn proposal() -> PatchProposal {
    PatchProposal::new(
        vec![PatchTarget {
            name: "openssl".into(),
            fixed_evr: "1:3.2.1-2.fc44".into(),
        }],
        true,
    )
    .unwrap()
}

fn propose(c: &mut RemediationCoordinator, a: &mut Audit) -> RemediationResponse {
    c.handle_propose_patch(
        1000,
        &ProposePatchRequest {
            request_id: 1,
            proposal: proposal(),
            reason: "cve".into(),
        },
        100,
        a,
    )
}

fn op(c: &mut RemediationCoordinator, a: &mut Audit, op: RemediationOp) -> RemediationResponse {
    c.handle_ipc(
        1000,
        Path::new("/nonexistent"),
        &RemediationRequest {
            kind: ActionKind::PackagePatch,
            request_id: 2,
            op,
        },
        200,
        a,
    )
}

fn approve(id: u64) -> RemediationOp {
    RemediationOp::Approve {
        remediation_id: id,
        reason: "ok".into(),
    }
}

fn state_of(c: &RemediationCoordinator, id: u64) -> RemediationState {
    c.patch_records().iter().find(|r| r.id == id).unwrap().state
}

// ---- AC3: privilege separation ------------------------------------------

#[test]
fn remediation_patch_privilege_dnf5_only_in_helper() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let needle = format!("/usr/bin/{}", "dnf5");
    let mut hits = Vec::new();
    for krate in ["retris-core", "retrisd", "retris-cli"] {
        let mut stack = vec![crates.join(krate).join("src")];
        while let Some(d) = stack.pop() {
            for e in fs::read_dir(&d).unwrap().flatten() {
                let p = e.path();
                if p.is_dir() {
                    stack.push(p);
                } else if p.extension().is_some_and(|x| x == "rs")
                    && fs::read_to_string(&p).unwrap().contains(&needle)
                {
                    hits.push(p);
                }
            }
        }
    }
    assert!(hits.is_empty(), "dnf5 path outside helper: {hits:?}");
    let helper = fs::read_to_string(crates.join("retris-patch-helper/src/main.rs")).unwrap();
    assert!(helper.contains(&needle));
}

#[test]
fn remediation_patch_privilege_capability_policy() {
    assert!(least_privilege_ok(
        "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000001000\n"
    ));
    assert!(!least_privilege_ok(
        "Uid:\t0\t0\t0\t0\nCapEff:\t0000000000001000\n"
    ));
    assert!(!least_privilege_ok(
        "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000000002\n"
    ));
    assert!(!least_privilege_ok(
        "Uid:\t1000\t1000\t1000\t1000\nCapEff:\t0000000000200000\n"
    ));
    assert!(!least_privilege_ok("garbage"));
    // the test process itself must not run with DAC_OVERRIDE/SYS_ADMIN
    // unless the CI container is root; only assert when non-root.
    let status = fs::read_to_string("/proc/self/status").unwrap();
    if status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|r| r.split_whitespace().nth(1))
        != Some("0")
    {
        assert!(least_privilege_ok(&status));
    }
}

// ---- AC4: prechecks ------------------------------------------------------

#[test]
fn remediation_patch_precheck_disabled_by_default() {
    let fx = Fx::new("disabled");
    let mut c = RemediationCoordinator::open(fx.config(false), 50);
    let mut a = Audit::default();
    assert_eq!(propose(&mut c, &mut a).ack, ACK_DENIED);
    assert!(c.patch_records().is_empty());
    assert_eq!(op(&mut c, &mut a, approve(1)).ack, ACK_DENIED);
    assert!(!fx.calls().contains("upgrade"));
    assert!(!fx.state_path().exists());
}

#[test]
fn remediation_patch_precheck_failures_change_nothing() {
    for (flag, why) in [("low_space", "space"), ("dry_fail", "dry-run")] {
        let fx = Fx::new(why);
        let mut c = RemediationCoordinator::open(fx.config(true), 50);
        let mut a = Audit::default();
        assert_eq!(propose(&mut c, &mut a).ack, ACK_OK);
        fx.flag(flag);
        assert_eq!(op(&mut c, &mut a, approve(1)).ack, ACK_FAILED, "{why}");
        assert_eq!(state_of(&c, 1), RemediationState::PendingApproval);
        assert!(!fx.calls().contains("upgrade"), "{why}");
        assert!(a.events.contains(&"patch_precheck_failed".to_string()));
    }
}

#[test]
fn remediation_patch_precheck_not_installed_or_already_fixed() {
    let fx = Fx::new("fixed");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    propose(&mut c, &mut a);
    fx.w(
        "rpm_state",
        "openssl|openssl-1:3.2.1-2.fc44.x86_64|1:3.2.1-2.fc44\n",
    );
    assert_eq!(op(&mut c, &mut a, approve(1)).ack, ACK_FAILED);
    fx.w("rpm_state", "");
    assert_eq!(op(&mut c, &mut a, approve(1)).ack, ACK_FAILED);
    assert!(!fx.calls().contains("upgrade"));
}

#[test]
fn remediation_patch_precheck_dry_run_op_has_no_side_effects() {
    let fx = Fx::new("dry");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    propose(&mut c, &mut a);
    let r = op(&mut c, &mut a, RemediationOp::DryRun { remediation_id: 1 });
    assert_eq!(r.ack, ACK_OK);
    assert!(!fx.calls().contains("upgrade"));
    assert_eq!(state_of(&c, 1), RemediationState::PendingApproval);
}

// ---- AC5: approval gating ------------------------------------------------

#[test]
fn remediation_patch_approval_required_before_upgrade() {
    let fx = Fx::new("approval");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    let r = propose(&mut c, &mut a);
    assert_eq!(r.ack, ACK_OK);
    assert_eq!(r.items[0].vector, "package_patch");
    assert_eq!(state_of(&c, 1), RemediationState::PendingApproval);
    assert!(!fx.calls().contains("upgrade"), "propose must not upgrade");
    // reject path never upgrades either
    let rej = op(
        &mut c,
        &mut a,
        RemediationOp::Reject {
            remediation_id: 1,
            reason: "no".into(),
        },
    );
    assert_eq!(rej.ack, ACK_OK);
    assert_eq!(state_of(&c, 1), RemediationState::Rejected);
    assert_eq!(op(&mut c, &mut a, approve(1)).ack, retris_core::ACK_INVALID);
    assert!(!fx.calls().contains("upgrade"));
}

#[test]
fn remediation_patch_approval_audit_failure_blocks_upgrade() {
    let fx = Fx::new("auditfail");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    propose(&mut c, &mut a);
    a.fail_on = Some("patch_approved");
    assert_eq!(op(&mut c, &mut a, approve(1)).ack, ACK_FAILED);
    assert!(!fx.calls().contains("upgrade"));
    assert_eq!(state_of(&c, 1), RemediationState::PendingApproval);
}

// ---- AC6: store ----------------------------------------------------------

#[test]
fn remediation_patch_store_persists_tx_and_nevra_atomically() {
    let fx = Fx::new("store");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    propose(&mut c, &mut a);
    assert_eq!(op(&mut c, &mut a, approve(1)).ack, ACK_OK);
    let mode = fs::metadata(fx.state_path()).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let PatchLoad::Loaded(d) = PatchStore::new(fx.state_path()).load(300) else {
        panic!("store must load");
    };
    let r = &d.records[0];
    assert_eq!(r.tx_id, Some(42));
    assert_eq!(r.pre_upgrade_nevra, vec!["openssl-1:3.2.0-1.fc44.x86_64"]);
    // no temp files left behind
    let leftovers: Vec<_> = fs::read_dir(fx.state_path().parent().unwrap())
        .unwrap()
        .flatten()
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(leftovers.is_empty());
}

#[test]
fn remediation_patch_store_corrupt_and_permissive_quarantined() {
    for perms in [0o600u32, 0o644] {
        let fx = Fx::new("corrupt");
        let p = fx.state_path();
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(&p, "RETRIS_PATCH_V1 2\n1|bogus|x\n").unwrap();
        fs::set_permissions(&p, fs::Permissions::from_mode(perms)).unwrap();
        let c = RemediationCoordinator::open(fx.config(true), 77);
        assert!(c.was_corrupt_on_load());
        assert!(c.patch_records().is_empty());
        assert!(!p.exists(), "corrupt file must be moved aside");
    }
}

#[test]
fn remediation_patch_store_survives_restart() {
    let fx = Fx::new("restart");
    {
        let mut c = RemediationCoordinator::open(fx.config(true), 50);
        let mut a = Audit::default();
        propose(&mut c, &mut a);
    }
    let c = RemediationCoordinator::open(fx.config(true), 60);
    assert_eq!(c.patch_records().len(), 1);
    assert_eq!(state_of(&c, 1), RemediationState::PendingApproval);
}

// ---- AC7: verification ---------------------------------------------------

#[test]
fn remediation_patch_verify_success_and_advisory_reboot() {
    let fx = Fx::new("verify");
    fx.flag("reboot");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    propose(&mut c, &mut a);
    let r = op(&mut c, &mut a, approve(1));
    assert_eq!(r.ack, ACK_OK);
    assert_eq!(state_of(&c, 1), RemediationState::Verified);
    assert!(c.patch_records()[0].reboot_required);
    assert!(r.items[0].evidence.contains("reboot_required=1"));
    let calls = fx.calls();
    assert!(calls.contains("rpm -V openssl"));
    assert!(!calls.contains("reboot\n") && !calls.contains("helper reboot"));
    for ev in [
        "patch_proposed",
        "patch_approved",
        "patch_executed",
        "patch_verified",
    ] {
        assert!(a.events.contains(&ev.to_string()), "{ev}");
    }
}

#[test]
fn remediation_patch_verify_failures_mark_failed_and_keep_tx() {
    for flag in ["rpmv_fail", "stale"] {
        let fx = Fx::new(flag);
        let mut c = RemediationCoordinator::open(fx.config(true), 50);
        let mut a = Audit::default();
        propose(&mut c, &mut a);
        if flag == "rpmv_fail" {
            fx.flag("rpmv_fail");
        } else {
            // helper "succeeds" but installed version stays below the fix
            fx.w(
                "rpm_state.new",
                "openssl|openssl-1:3.2.0-1.fc44.x86_64|1:3.2.0-1.fc44\n",
            );
        }
        assert_eq!(op(&mut c, &mut a, approve(1)).ack, ACK_FAILED, "{flag}");
        assert_eq!(state_of(&c, 1), RemediationState::Failed);
        assert_eq!(c.patch_records()[0].tx_id, Some(42));
        assert!(a.events.contains(&"patch_failed".to_string()));
    }
}

#[test]
fn remediation_patch_verify_upgrade_failure_records_failed() {
    let fx = Fx::new("upfail");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    propose(&mut c, &mut a);
    fx.flag("upgrade_fail");
    assert_eq!(op(&mut c, &mut a, approve(1)).ack, ACK_FAILED);
    assert_eq!(state_of(&c, 1), RemediationState::Failed);
    assert_eq!(c.patch_records()[0].tx_id, None);
}

// ---- AC8: rollback -------------------------------------------------------

fn rollback(id: u64) -> RemediationOp {
    RemediationOp::Rollback {
        remediation_id: id,
        reason: "revert".into(),
    }
}

#[test]
fn remediation_patch_rollback_restores_and_confirms() {
    let fx = Fx::new("rb");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    propose(&mut c, &mut a);
    op(&mut c, &mut a, approve(1));
    let r = op(&mut c, &mut a, rollback(1));
    assert_eq!(r.ack, ACK_OK);
    assert_eq!(state_of(&c, 1), RemediationState::RolledBack);
    assert!(fx.calls().contains("helper undo 42"));
    assert!(a.events.contains(&"patch_rollback_completed".to_string()));
}

#[test]
fn remediation_patch_rollback_failure_is_honest() {
    let fx = Fx::new("rbfail");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    propose(&mut c, &mut a);
    op(&mut c, &mut a, approve(1));
    fx.flag("undo_fail");
    let r = op(&mut c, &mut a, rollback(1));
    assert_eq!(r.ack, ACK_FAILED);
    assert_eq!(state_of(&c, 1), RemediationState::RollbackFailed);
    assert!(c.patch_records()[0].reason.contains("manual recovery"));
    assert!(a.events.contains(&"patch_rollback_failed".to_string()));
}

#[test]
fn remediation_patch_rollback_requires_executed_tx() {
    let fx = Fx::new("rbpending");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    propose(&mut c, &mut a);
    assert_eq!(
        op(&mut c, &mut a, rollback(1)).ack,
        retris_core::ACK_INVALID
    );
    assert!(!fx.calls().contains("undo"));
}

#[test]
fn remediation_patch_rollback_readback_mismatch_fails() {
    let fx = Fx::new("rbmismatch");
    let mut c = RemediationCoordinator::open(fx.config(true), 50);
    let mut a = Audit::default();
    propose(&mut c, &mut a);
    op(&mut c, &mut a, approve(1));
    // helper "undoes" to a different version than the recorded pre-upgrade NEVRA
    fx.w(
        "rpm_state.old",
        "openssl|openssl-1:3.1.0-1.fc44.x86_64|1:3.1.0-1.fc44\n",
    );
    assert_eq!(op(&mut c, &mut a, rollback(1)).ack, ACK_FAILED);
    assert_eq!(state_of(&c, 1), RemediationState::RollbackFailed);
}

#[test]
fn remediation_patch_approve_survives_prune_index_shift() {
    use retrisd::remediation::patch::PATCH_RETENTION_SECS;
    let fx = Fx::new("prune-shift");
    let p = fx.state_path();
    fs::create_dir_all(p.parent().unwrap()).unwrap();
    fs::write(
        &p,
        "RETRIS_PATCH_V1 2\n1|rolled_back|1|1|1000|1|1|40|0|0|curl=8.9.0-1.fc44|curl-8.8.0-1.fc44.x86_64|old\n",
    )
    .unwrap();
    fs::set_permissions(&p, fs::Permissions::from_mode(0o600)).unwrap();

    let mut c = RemediationCoordinator::open(fx.config(true), 10);
    assert_eq!(c.patch_records().len(), 1);
    let mut a = Audit::default();
    let prop = propose(&mut c, &mut a);
    assert_eq!(prop.ack, ACK_OK);
    assert_eq!(prop.items[0].id, 2);

    // Advance past PATCH_RETENTION_SECS so record 1 is pruned during approve(2)'s first persist().
    let r = c.handle_ipc(
        1000,
        Path::new("/nonexistent"),
        &RemediationRequest {
            kind: ActionKind::PackagePatch,
            request_id: 9,
            op: approve(2),
        },
        1 + PATCH_RETENTION_SECS + 100,
        &mut a,
    );
    assert_eq!(r.ack, ACK_OK);
    assert_eq!(c.patch_records().len(), 1);
    assert_eq!(c.patch_records()[0].id, 2);
    assert_eq!(c.patch_records()[0].state, RemediationState::Verified);
    assert_eq!(c.patch_records()[0].tx_id, Some(42));
}
