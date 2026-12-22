//! `PackagePatch` remediation coordinator (TASK-020).
//!
//! `retrisd` never runs `dnf5` and never holds more than `CAP_NET_ADMIN`:
//! every package mutation goes through the single-shot
//! `retris-patch-helper` (fixed argv, cleared environment). `retrisd` only
//! runs unprivileged read-only `rpm -q` / `rpm -V` / `df` checks.
//!
//! Every proposal is `pending_approval` until an operator explicitly
//! approves it (no auto-approval). The Class A store (`0700`/`0600`,
//! atomic temp + fsync + rename) is separate from the firewall store but
//! shares its atomic-write and quarantine semantics.

use std::fs;
use std::io::Read as _;
use std::net::Ipv4Addr;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use retris_core::{
    is_older_than_fixed, parse_evr, sanitise_summary, satisfies_fixed, PatchProposal, PatchTarget,
    ProposePatchRequest, RemediationOp, RemediationRequest, RemediationResponse, RemediationState,
    RemediationWireItem, ACK_DENIED, ACK_FAILED, ACK_INVALID, ACK_OK, MAX_REMED_LIST_LIMIT,
    MAX_SUMMARY_CHARS, MIN_FREE_BYTES,
};

use super::store::{atomic_write, escape_field, unescape_field};
use super::RemediationAuditSink;
use retris_core::DaemonConfig;

pub const MAX_PATCH_RECORDS: usize = 1_000;
pub const PATCH_RETENTION_SECS: u64 = 30 * 86_400;
const HEADER_PREFIX: &str = "RETRIS_PATCH_V1 ";
const DEFAULT_STATE: &str = "/var/lib/retris/patch.state";
const DEFAULT_HELPER: &str = "/usr/libexec/retris-patch-helper";
const DEFAULT_RPM: &str = "/usr/bin/rpm";
const DEFAULT_DF: &str = "/usr/bin/df";
const RPM_TIMEOUT: Duration = Duration::from_secs(30);
const HELPER_TIMEOUT: Duration = Duration::from_secs(900);
const MAX_CAPTURE: usize = 256 * 1024;

/// One persisted `PackagePatch` record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchRecord {
    pub id: u64,
    pub proposal: PatchProposal,
    pub state: RemediationState,
    pub created_at: u64,
    pub updated_at: u64,
    pub actor_uid: Option<u32>,
    pub reason: String,
    pub applied_at: Option<u64>,
    pub verified_at: Option<u64>,
    pub pre_upgrade_nevra: Vec<String>,
    pub tx_id: Option<u64>,
    pub reboot_required: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PatchData {
    pub next_id: u64,
    pub records: Vec<PatchRecord>,
}

impl Default for PatchData {
    fn default() -> Self {
        Self {
            next_id: 1,
            records: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PatchLoad {
    Missing,
    Loaded(PatchData),
    CorruptQuarantined,
}

/// Class A patch state store.
#[derive(Debug, Clone)]
pub struct PatchStore {
    path: PathBuf,
}

fn nevra_ok(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 200
        && s.chars().all(|c| {
            c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '+' | '-' | ':' | '~' | '^')
        })
}

impl PatchStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn load(&self, now_secs: u64) -> PatchLoad {
        #[cfg(unix)]
        match super::store::mode_too_permissive(&self.path) {
            Some(true) => {
                self.quarantine(now_secs);
                return PatchLoad::CorruptQuarantined;
            }
            Some(false) => {}
            None => {
                if !self.path.exists() {
                    return PatchLoad::Missing;
                }
                self.quarantine(now_secs);
                return PatchLoad::CorruptQuarantined;
            }
        }
        match fs::read_to_string(&self.path) {
            Ok(c) => match parse(&c) {
                Some(d) => PatchLoad::Loaded(d),
                None => {
                    self.quarantine(now_secs);
                    PatchLoad::CorruptQuarantined
                }
            },
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => PatchLoad::Missing,
            Err(_) => {
                self.quarantine(now_secs);
                PatchLoad::CorruptQuarantined
            }
        }
    }

    pub fn save(&self, data: &PatchData) -> std::io::Result<()> {
        atomic_write(&self.path, &serialize(data))
    }

    pub fn prune(data: &mut PatchData, now_secs: u64) {
        data.records.retain(|r| {
            !(r.state.is_terminal() && now_secs.saturating_sub(r.updated_at) > PATCH_RETENTION_SECS)
        });
        while data.records.len() > MAX_PATCH_RECORDS {
            match data.records.iter().position(|r| r.state.is_terminal()) {
                Some(i) => {
                    data.records.remove(i);
                }
                None => {
                    data.records.remove(0);
                }
            }
        }
    }

    fn quarantine(&self, now_secs: u64) {
        let mut q = self.path.as_os_str().to_os_string();
        q.push(format!(".corrupt.{now_secs}"));
        let _ = fs::rename(&self.path, PathBuf::from(q));
    }
}

fn opt(v: Option<u64>) -> String {
    v.map_or("-".into(), |x| x.to_string())
}

fn parse_opt(s: &str) -> Option<Option<u64>> {
    if s == "-" {
        Some(None)
    } else {
        s.parse().ok().map(Some)
    }
}

fn serialize(data: &PatchData) -> String {
    let mut out = format!("{HEADER_PREFIX}{}\n", data.next_id);
    for r in &data.records {
        let targets: Vec<String> = r
            .proposal
            .targets
            .iter()
            .map(|t| format!("{}={}", t.name, t.fixed_evr))
            .collect();
        out.push_str(&format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            r.id,
            r.state.as_str(),
            r.created_at,
            r.updated_at,
            r.actor_uid.map_or("-".into(), |u| u.to_string()),
            opt(r.applied_at),
            opt(r.verified_at),
            opt(r.tx_id),
            u8::from(r.reboot_required),
            u8::from(r.proposal.exposure_correlated),
            escape_field(&targets.join(",")),
            escape_field(&r.pre_upgrade_nevra.join(",")),
            escape_field(&r.reason),
        ));
    }
    out
}

fn parse(content: &str) -> Option<PatchData> {
    let mut lines = content.lines();
    let next_id: u64 = lines
        .next()?
        .strip_prefix(HEADER_PREFIX)?
        .trim()
        .parse()
        .ok()?;
    if next_id == 0 {
        return None;
    }
    let mut records = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let c: Vec<&str> = line.split('|').collect();
        if c.len() != 13 {
            return None;
        }
        let id: u64 = c[0].parse().ok()?;
        if id == 0 {
            return None;
        }
        let state = RemediationState::parse(c[1])?;
        let flag = |s: &str| match s {
            "0" => Some(false),
            "1" => Some(true),
            _ => None,
        };
        let mut targets = Vec::new();
        for item in unescape_field(c[10])?.split(',') {
            let (name, evr) = item.split_once('=')?;
            targets.push(PatchTarget {
                name: name.to_string(),
                fixed_evr: evr.to_string(),
            });
        }
        let proposal = PatchProposal::new(targets, flag(c[9])?).ok()?;
        let nevra_raw = unescape_field(c[11])?;
        let pre_upgrade_nevra: Vec<String> = if nevra_raw.is_empty() {
            Vec::new()
        } else {
            nevra_raw.split(',').map(str::to_string).collect()
        };
        if !pre_upgrade_nevra.iter().all(|n| nevra_ok(n)) {
            return None;
        }
        records.push(PatchRecord {
            id,
            proposal,
            state,
            created_at: c[2].parse().ok()?,
            updated_at: c[3].parse().ok()?,
            actor_uid: match c[4] {
                "-" => None,
                s => Some(s.parse().ok()?),
            },
            reason: sanitise_summary(&unescape_field(c[12])?, MAX_SUMMARY_CHARS),
            applied_at: parse_opt(c[5])?,
            verified_at: parse_opt(c[6])?,
            tx_id: parse_opt(c[7])?,
            reboot_required: flag(c[8])?,
            pre_upgrade_nevra,
        });
    }
    Some(PatchData { next_id, records })
}

// ---------------------------------------------------------------- runner

/// Runs `path argv...` with a cleared environment and bounded output.
/// Returns `(exit_success, stdout)`; `None` on spawn failure or timeout.
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
fn run_capture(path: &str, argv: &[&str], timeout: Duration) -> Option<(bool, String)> {
    use std::process::{Command, Stdio};
    let mut child = Command::new(path)
        .args(argv)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .ok()?;
    let mut pipe = child.stdout.take()?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let _ = pipe
            .by_ref()
            .take(MAX_CAPTURE as u64 + 1)
            .read_to_end(&mut buf);
        buf
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return None,
        }
    };
    let buf = reader.join().ok()?;
    if buf.len() > MAX_CAPTURE {
        return None;
    }
    Some((status.success(), String::from_utf8_lossy(&buf).into_owned()))
}

// ------------------------------------------------------------ coordinator

/// Owns `PackagePatch` lifecycle: propose, precheck, approve, verify, rollback.
pub struct PatchCoordinator {
    config: DaemonConfig,
    store: PatchStore,
    data: PatchData,
    corrupt_on_load: bool,
}

fn denied(request_id: u64, ack: u8) -> RemediationResponse {
    RemediationResponse {
        request_id,
        ack,
        items: Vec::new(),
    }
}

impl PatchCoordinator {
    pub fn open(config: DaemonConfig, now_secs: u64) -> Self {
        let store = PatchStore::new(
            config
                .patch_state_path
                .clone()
                .unwrap_or_else(|| DEFAULT_STATE.to_string()),
        );
        let (mut data, corrupt_on_load) = if config.patch_remediation_enabled {
            match store.load(now_secs) {
                PatchLoad::Loaded(d) => (d, false),
                PatchLoad::Missing => (PatchData::default(), false),
                PatchLoad::CorruptQuarantined => (PatchData::default(), true),
            }
        } else {
            (PatchData::default(), false)
        };
        PatchStore::prune(&mut data, now_secs);
        Self {
            config,
            store,
            data,
            corrupt_on_load,
        }
    }

    pub fn was_corrupt_on_load(&self) -> bool {
        self.corrupt_on_load
    }

    pub fn records(&self) -> &[PatchRecord] {
        &self.data.records
    }

    fn rpm(&self) -> &str {
        self.config.patch_rpm_path.as_deref().unwrap_or(DEFAULT_RPM)
    }

    fn df(&self) -> &str {
        self.config.patch_df_path.as_deref().unwrap_or(DEFAULT_DF)
    }

    fn helper(&self) -> &str {
        self.config
            .patch_helper_path
            .as_deref()
            .unwrap_or(DEFAULT_HELPER)
    }

    /// `rpm -q` for one package: `(nevra, evr)` per installed instance.
    fn installed(&self, name: &str) -> Result<Vec<(String, String)>, &'static str> {
        let (ok, out) = run_capture(
            self.rpm(),
            &[
                "-q",
                "--qf",
                "%{NEVRA}|%{EPOCHNUM}:%{VERSION}-%{RELEASE}\\n",
                name,
            ],
            RPM_TIMEOUT,
        )
        .ok_or("rpm query failed")?;
        if !ok {
            return Err("package not installed");
        }
        let mut v = Vec::new();
        for line in out.lines().filter(|l| !l.is_empty()) {
            let (nevra, evr) = line.split_once('|').ok_or("rpm output invalid")?;
            if !nevra_ok(nevra) || parse_evr(evr).is_err() {
                return Err("rpm output invalid");
            }
            v.push((nevra.to_string(), evr.to_string()));
        }
        if v.is_empty() {
            return Err("package not installed");
        }
        Ok(v)
    }

    fn free_space_ok(&self) -> bool {
        let Some((true, out)) = run_capture(self.df(), &["-Pk", "/var", "/usr"], RPM_TIMEOUT)
        else {
            return false;
        };
        let avail: Vec<u64> = out
            .lines()
            .skip(1)
            .filter_map(|l| l.split_whitespace().nth(3)?.parse::<u64>().ok())
            .collect();
        avail.len() >= 2
            && avail
                .iter()
                .all(|kib| kib.saturating_mul(1024) >= MIN_FREE_BYTES)
    }

    fn helper_run(&self, argv: &[&str]) -> Option<(bool, String)> {
        run_capture(self.helper(), argv, HELPER_TIMEOUT)
    }

    /// Mandatory prechecks (no side effects). Returns pre-upgrade NEVRA list.
    pub fn precheck(&self, rec: &PatchRecord) -> Result<Vec<String>, &'static str> {
        if !self.config.patch_remediation_enabled {
            return Err("patch remediation disabled");
        }
        let mut pre = Vec::new();
        for t in &rec.proposal.targets {
            let inst = self.installed(&t.name)?;
            for (nevra, evr) in inst {
                if !is_older_than_fixed(&evr, &t.fixed_evr).map_err(|_| "evr invalid")? {
                    return Err("package already at or above fixed version");
                }
                pre.push(nevra);
            }
        }
        if !self.free_space_ok() {
            return Err("insufficient free space");
        }
        let mut argv = vec!["dry-run"];
        argv.extend(rec.proposal.names());
        match self.helper_run(&argv) {
            Some((true, _)) => {}
            _ => return Err("dnf5 dry-run failed"),
        }
        Ok(pre)
    }

    /// Post-patch verification: EVR `>= fixed`, `rpm -V`, advisory reboot flag.
    fn verify(&self, rec: &PatchRecord) -> Result<bool, &'static str> {
        for t in &rec.proposal.targets {
            for (_, evr) in self.installed(&t.name)? {
                if !satisfies_fixed(&evr, &t.fixed_evr).map_err(|_| "evr invalid")? {
                    return Err("installed version below fixed version");
                }
            }
        }
        let mut argv = vec!["-V"];
        argv.extend(rec.proposal.names());
        match run_capture(self.rpm(), &argv, RPM_TIMEOUT) {
            Some((true, _)) => {}
            _ => return Err("rpm -V integrity check failed"),
        }
        let reboot = matches!(
            self.helper_run(&["needs-restarting"]),
            Some((true, out)) if out.trim() == "reboot_required=1"
        );
        Ok(reboot)
    }

    fn persist(&mut self, now: u64) -> bool {
        PatchStore::prune(&mut self.data, now);
        self.store.save(&self.data).is_ok()
    }

    fn find(&self, id: u64) -> Option<usize> {
        self.data.records.iter().position(|r| r.id == id)
    }

    /// `OP_REMED_PROPOSE_PATCH`: creates a `pending_approval` record only.
    pub fn handle_propose(
        &mut self,
        actor_uid: u32,
        req: &ProposePatchRequest,
        now: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> RemediationResponse {
        if !self.config.patch_remediation_enabled {
            let _ = audit.emit_remediation(
                "patch_failed",
                Some(actor_uid),
                0,
                None,
                "patch remediation disabled",
            );
            return denied(req.request_id, ACK_DENIED);
        }
        let id = self.data.next_id;
        if audit
            .emit_remediation("patch_proposed", Some(actor_uid), id, None, &req.reason)
            .is_err()
        {
            return denied(req.request_id, ACK_FAILED);
        }
        self.data.next_id = id.saturating_add(1);
        self.data.records.push(PatchRecord {
            id,
            proposal: req.proposal.clone(),
            state: RemediationState::PendingApproval,
            created_at: now,
            updated_at: now,
            actor_uid: Some(actor_uid),
            reason: sanitise_summary(&req.reason, MAX_SUMMARY_CHARS),
            applied_at: None,
            verified_at: None,
            pre_upgrade_nevra: Vec::new(),
            tx_id: None,
            reboot_required: false,
        });
        if !self.persist(now) {
            self.data.records.pop();
            let _ = audit.emit_remediation(
                "patch_failed",
                Some(actor_uid),
                id,
                None,
                "state store write failed",
            );
            return denied(req.request_id, ACK_FAILED);
        }
        self.ok_item(req.request_id, id)
    }

    /// Handles `OP_REMED_*` `3..=8` requests of kind `PackagePatch`.
    pub fn handle_ipc(
        &mut self,
        actor_uid: u32,
        req: &RemediationRequest,
        now: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> RemediationResponse {
        let rid = req.request_id;
        match &req.op {
            RemediationOp::List {
                state_filter,
                limit,
                offset,
            } => {
                let cap = usize::from((*limit).min(MAX_REMED_LIST_LIMIT));
                let items = self
                    .data
                    .records
                    .iter()
                    .filter(|r| *state_filter == 0xFF || (r.state as u8) == *state_filter)
                    .skip(*offset as usize)
                    .take(cap)
                    .map(wire_item)
                    .collect();
                RemediationResponse {
                    request_id: rid,
                    ack: ACK_OK,
                    items,
                }
            }
            RemediationOp::Show { remediation_id } => match self.find(*remediation_id) {
                Some(i) => RemediationResponse {
                    request_id: rid,
                    ack: ACK_OK,
                    items: vec![wire_item(&self.data.records[i])],
                },
                None => denied(rid, ACK_INVALID),
            },
            RemediationOp::DryRun { remediation_id } => {
                if !self.config.patch_remediation_enabled {
                    return denied(rid, ACK_DENIED);
                }
                let Some(i) = self.find(*remediation_id) else {
                    return denied(rid, ACK_INVALID);
                };
                match self.precheck(&self.data.records[i]) {
                    Ok(_) => RemediationResponse {
                        request_id: rid,
                        ack: ACK_OK,
                        items: vec![wire_item(&self.data.records[i])],
                    },
                    Err(_) => denied(rid, ACK_FAILED),
                }
            }
            RemediationOp::Reject {
                remediation_id,
                reason,
            } => self.reject(rid, actor_uid, *remediation_id, reason, now, audit),
            RemediationOp::Approve {
                remediation_id,
                reason,
            } => self.approve(rid, actor_uid, *remediation_id, reason, now, audit),
            RemediationOp::Rollback {
                remediation_id,
                reason,
            } => self.rollback(rid, actor_uid, *remediation_id, reason, now, audit),
        }
    }

    fn reject(
        &mut self,
        rid: u64,
        actor: u32,
        id: u64,
        reason: &str,
        now: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> RemediationResponse {
        if !self.config.patch_remediation_enabled {
            return denied(rid, ACK_DENIED);
        }
        let Some(i) = self.find(id) else {
            return denied(rid, ACK_INVALID);
        };
        if self.data.records[i].state != RemediationState::PendingApproval {
            return denied(rid, ACK_INVALID);
        }
        if audit
            .emit_remediation("patch_rejected", Some(actor), id, None, reason)
            .is_err()
        {
            return denied(rid, ACK_FAILED);
        }
        let prev = self.data.records[i].clone();
        let r = &mut self.data.records[i];
        r.state = RemediationState::Rejected;
        r.actor_uid = Some(actor);
        r.reason = sanitise_summary(reason, MAX_SUMMARY_CHARS);
        r.updated_at = now;
        if !self.persist(now) {
            if let Some(j) = self.find(id) {
                self.data.records[j] = prev;
            }
            return denied(rid, ACK_FAILED);
        }
        self.ok_item(rid, id)
    }

    fn ok_item(&self, rid: u64, id: u64) -> RemediationResponse {
        match self.find(id) {
            Some(i) => RemediationResponse {
                request_id: rid,
                ack: ACK_OK,
                items: vec![wire_item(&self.data.records[i])],
            },
            None => RemediationResponse {
                request_id: rid,
                ack: ACK_OK,
                items: Vec::new(),
            },
        }
    }

    fn fail_record(
        &mut self,
        id: u64,
        actor: Option<u32>,
        now: u64,
        why: &str,
        audit: &mut dyn RemediationAuditSink,
    ) {
        if let Some(i) = self.find(id) {
            let r = &mut self.data.records[i];
            r.state = RemediationState::Failed;
            r.reason = sanitise_summary(why, MAX_SUMMARY_CHARS);
            r.updated_at = now;
        }
        let _ = audit.emit_remediation("patch_failed", actor, id, None, why);
        let _ = self.persist(now);
    }

    fn approve(
        &mut self,
        rid: u64,
        actor: u32,
        id: u64,
        reason: &str,
        now: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> RemediationResponse {
        if !self.config.patch_remediation_enabled {
            let _ = audit.emit_remediation(
                "patch_precheck_failed",
                Some(actor),
                id,
                None,
                "patch remediation disabled",
            );
            return denied(rid, ACK_DENIED);
        }
        let Some(i) = self.find(id) else {
            return denied(rid, ACK_INVALID);
        };
        if self.data.records[i].state != RemediationState::PendingApproval {
            return denied(rid, ACK_INVALID);
        }
        let pre = match self.precheck(&self.data.records[i]) {
            Ok(p) => p,
            Err(why) => {
                let _ = audit.emit_remediation("patch_precheck_failed", Some(actor), id, None, why);
                return denied(rid, ACK_FAILED);
            }
        };
        // Fail-closed intent audit before any package mutation.
        if audit
            .emit_remediation("patch_approved", Some(actor), id, None, reason)
            .is_err()
        {
            return denied(rid, ACK_FAILED);
        }
        {
            let r = &mut self.data.records[i];
            r.state = RemediationState::Approved;
            r.actor_uid = Some(actor);
            r.reason = sanitise_summary(reason, MAX_SUMMARY_CHARS);
            r.pre_upgrade_nevra = pre;
            r.updated_at = now;
        }
        if !self.persist(now) {
            if let Some(j) = self.find(id) {
                let r = &mut self.data.records[j];
                r.state = RemediationState::PendingApproval;
                r.pre_upgrade_nevra.clear();
            }
            return denied(rid, ACK_FAILED);
        }

        let Some(i) = self.find(id) else {
            return denied(rid, ACK_FAILED);
        };
        let mut argv = vec!["upgrade"];
        let rec = self.data.records[i].clone();
        argv.extend(rec.proposal.names());
        let tx = match self.helper_run(&argv) {
            Some((true, out)) => out
                .lines()
                .find_map(|l| l.strip_prefix("tx_id=")?.trim().parse::<u64>().ok()),
            _ => None,
        };
        let Some(tx) = tx else {
            self.fail_record(id, Some(actor), now, "dnf5 upgrade failed", audit);
            return denied(rid, ACK_FAILED);
        };
        if let Some(i) = self.find(id) {
            let r = &mut self.data.records[i];
            r.state = RemediationState::Executed;
            r.tx_id = Some(tx);
            r.applied_at = Some(now);
            r.updated_at = now;
        }
        let _ = audit.emit_remediation("patch_executed", Some(actor), id, None, "upgrade executed");
        let _ = self.persist(now);

        let Some(i) = self.find(id) else {
            return denied(rid, ACK_FAILED);
        };
        match self.verify(&self.data.records[i].clone()) {
            Ok(reboot) => {
                if let Some(i) = self.find(id) {
                    let r = &mut self.data.records[i];
                    r.state = RemediationState::Verified;
                    r.verified_at = Some(now);
                    r.reboot_required = reboot;
                    r.updated_at = now;
                }
                let _ = audit.emit_remediation("patch_verified", Some(actor), id, None, "verified");
                if !self.persist(now) {
                    return denied(rid, ACK_FAILED);
                }
                self.ok_item(rid, id)
            }
            Err(why) => {
                // tx_id retained so the operator may explicitly roll back.
                self.fail_record(id, Some(actor), now, why, audit);
                denied(rid, ACK_FAILED)
            }
        }
    }

    fn rollback(
        &mut self,
        rid: u64,
        actor: u32,
        id: u64,
        reason: &str,
        now: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> RemediationResponse {
        if !self.config.patch_remediation_enabled {
            return denied(rid, ACK_DENIED);
        }
        let Some(i) = self.find(id) else {
            return denied(rid, ACK_INVALID);
        };
        let rec = self.data.records[i].clone();
        let eligible = matches!(
            rec.state,
            RemediationState::Executed | RemediationState::Verified | RemediationState::Failed
        );
        let Some(tx) = rec.tx_id.filter(|_| eligible) else {
            return denied(rid, ACK_INVALID);
        };
        if audit
            .emit_remediation("patch_rollback_initiated", Some(actor), id, None, reason)
            .is_err()
        {
            return denied(rid, ACK_FAILED);
        }
        let tx_s = tx.to_string();
        let undone = matches!(self.helper_run(&["undo", &tx_s]), Some((true, _)));
        let mut restored = false;
        if undone {
            let mut now_nevra = Vec::new();
            let mut ok = true;
            for t in &rec.proposal.targets {
                match self.installed(&t.name) {
                    Ok(v) => now_nevra.extend(v.into_iter().map(|(n, _)| n)),
                    Err(_) => ok = false,
                }
            }
            let mut want = rec.pre_upgrade_nevra.clone();
            want.sort();
            now_nevra.sort();
            restored = ok && want == now_nevra;
        }
        let r = &mut self.data.records[i];
        r.actor_uid = Some(actor);
        r.updated_at = now;
        if restored {
            r.state = RemediationState::RolledBack;
            r.reason = sanitise_summary(reason, MAX_SUMMARY_CHARS);
            let _ = audit.emit_remediation(
                "patch_rollback_completed",
                Some(actor),
                id,
                None,
                "rollback completed",
            );
            let _ = self.persist(now);
            self.ok_item(rid, id)
        } else {
            r.state = RemediationState::RollbackFailed;
            r.reason = sanitise_summary(
                &format!("manual recovery required: review dnf5 history info {tx}"),
                MAX_SUMMARY_CHARS,
            );
            let _ = audit.emit_remediation(
                "patch_rollback_failed",
                Some(actor),
                id,
                None,
                "rollback failed; manual recovery required",
            );
            let _ = self.persist(now);
            denied(rid, ACK_FAILED)
        }
    }

    /// Typed T4 remote `package_patch` execution (TASK-040).
    /// Enforces `patch_remediation_enabled`, `!corrupt_on_load`, never leaves orphaned
    /// `PendingApproval` on precheck failure, retains `tx_id` on post-upgrade verify failure,
    /// and never triggers automatic reboot (`SR-FAIL-3`).
    pub fn execute_remote_patch(
        &mut self,
        proposal: PatchProposal,
        reason: &str,
        now: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> retris_core::cloud::RemoteExecOutcome {
        use retris_core::cloud::{RemoteExecOutcome, RemoteOpStatus};
        if !self.config.patch_remediation_enabled {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RejectedByAgent,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "patch remediation disabled".to_string(),
            };
        }
        if self.corrupt_on_load {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RejectedByAgent,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "patch state store corrupt on load".to_string(),
            };
        }

        let id = self.data.next_id;
        self.data.next_id = id.saturating_add(1);
        self.data.records.push(PatchRecord {
            id,
            proposal,
            state: RemediationState::PendingApproval,
            created_at: now,
            updated_at: now,
            actor_uid: None,
            reason: sanitise_summary(reason, MAX_SUMMARY_CHARS),
            applied_at: None,
            verified_at: None,
            pre_upgrade_nevra: Vec::new(),
            tx_id: None,
            reboot_required: false,
        });
        if audit
            .emit_remediation("patch_proposed", None, id, None, reason)
            .is_err()
            || !self.persist(now)
        {
            if let Some(j) = self.find(id) {
                self.data.records.remove(j);
            }
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "failed to persist remote patch proposal".to_string(),
            };
        }

        let Some(i) = self.find(id) else {
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: None,
                rollback_triggered: false,
                reboot_required: false,
                summary: "patch record missing after persist".to_string(),
            };
        };
        let pre = match self.precheck(&self.data.records[i].clone()) {
            Ok(p) => p,
            Err(why) => {
                // Never leave orphaned PendingApproval on remote precheck failure.
                if let Some(j) = self.find(id) {
                    let r = &mut self.data.records[j];
                    r.state = RemediationState::Failed;
                    r.reason = sanitise_summary(why, MAX_SUMMARY_CHARS);
                    r.updated_at = now;
                }
                let _ = audit.emit_remediation("patch_precheck_failed", None, id, None, why);
                let _ = self.persist(now);
                return RemoteExecOutcome {
                    status: RemoteOpStatus::PrecheckFailed,
                    local_remediation_id: Some(id),
                    rollback_triggered: false,
                    reboot_required: false,
                    summary: why.to_string(),
                };
            }
        };

        if audit
            .emit_remediation("patch_approved", None, id, None, reason)
            .is_err()
        {
            self.fail_record(id, None, now, "audit write failed before upgrade", audit);
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: Some(id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "audit write failed before upgrade".to_string(),
            };
        }

        if let Some(j) = self.find(id) {
            let r = &mut self.data.records[j];
            r.state = RemediationState::Approved;
            r.pre_upgrade_nevra = pre;
            r.updated_at = now;
        }
        if !self.persist(now) {
            self.fail_record(id, None, now, "state store write failed", audit);
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: Some(id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "state store write failed".to_string(),
            };
        }

        let Some(i) = self.find(id) else {
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: Some(id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "patch record missing before upgrade".to_string(),
            };
        };
        let mut argv = vec!["upgrade"];
        let rec = self.data.records[i].clone();
        argv.extend(rec.proposal.names());
        let tx = match self.helper_run(&argv) {
            Some((true, out)) => out
                .lines()
                .find_map(|l| l.strip_prefix("tx_id=")?.trim().parse::<u64>().ok()),
            _ => None,
        };
        let Some(tx) = tx else {
            self.fail_record(id, None, now, "dnf5 upgrade failed", audit);
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: Some(id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "dnf5 upgrade failed".to_string(),
            };
        };

        if let Some(j) = self.find(id) {
            let r = &mut self.data.records[j];
            r.state = RemediationState::Executed;
            r.tx_id = Some(tx);
            r.applied_at = Some(now);
            r.updated_at = now;
        }
        let _ = audit.emit_remediation("patch_executed", None, id, None, "upgrade executed");
        let _ = self.persist(now);

        let Some(i) = self.find(id) else {
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: Some(id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "patch record missing before verify".to_string(),
            };
        };
        match self.verify(&self.data.records[i].clone()) {
            Ok(reboot) => {
                if let Some(j) = self.find(id) {
                    let r = &mut self.data.records[j];
                    r.state = RemediationState::Verified;
                    r.verified_at = Some(now);
                    r.reboot_required = reboot;
                    r.updated_at = now;
                }
                let _ = audit.emit_remediation("patch_verified", None, id, None, "verified");
                if !self.persist(now) {
                    return RemoteExecOutcome {
                        status: RemoteOpStatus::Failed,
                        local_remediation_id: Some(id),
                        rollback_triggered: false,
                        reboot_required: reboot,
                        summary: "verified but state store persist failed".to_string(),
                    };
                }
                RemoteExecOutcome {
                    status: RemoteOpStatus::Verified,
                    local_remediation_id: Some(id),
                    rollback_triggered: false,
                    reboot_required: reboot,
                    summary: if reboot {
                        "package patch verified; reboot recommended".to_string()
                    } else {
                        "package patch verified".to_string()
                    },
                }
            }
            Err(why) => {
                // Retain tx_id for explicit rollback.
                self.fail_record(id, None, now, why, audit);
                RemoteExecOutcome {
                    status: RemoteOpStatus::Failed,
                    local_remediation_id: Some(id),
                    rollback_triggered: false,
                    reboot_required: false,
                    summary: why.to_string(),
                }
            }
        }
    }

    /// Typed T4 remote `package_patch_rollback` execution (TASK-040).
    /// Blocks `patch.state` quarantine `next_id = 1` ID-aliasing by verifying canonical
    /// `targets` SHA-256 matches `expected_targets_sha256` before reading local `tx_id`.
    pub fn execute_remote_patch_rollback(
        &mut self,
        local_remediation_id: u64,
        expected_targets_sha256: &str,
        reason: &str,
        now: u64,
        audit: &mut dyn RemediationAuditSink,
    ) -> retris_core::cloud::RemoteExecOutcome {
        use retris_core::cloud::{
            canonical_targets_sha256, RemoteExecOutcome, RemoteOpStatus, RemotePatchTarget,
        };
        if !self.config.patch_remediation_enabled {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RejectedByAgent,
                local_remediation_id: Some(local_remediation_id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "patch remediation disabled".to_string(),
            };
        }
        if self.corrupt_on_load {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RejectedByAgent,
                local_remediation_id: Some(local_remediation_id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "patch state store corrupt on load".to_string(),
            };
        }
        let Some(i) = self.find(local_remediation_id) else {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RejectedByAgent,
                local_remediation_id: Some(local_remediation_id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "local patch record not found".to_string(),
            };
        };
        let rec = self.data.records[i].clone();
        let remote_targets: Vec<RemotePatchTarget> = rec
            .proposal
            .targets
            .iter()
            .map(|t| RemotePatchTarget {
                name: t.name.clone(),
                fixed_evr: t.fixed_evr.clone(),
            })
            .collect();
        let actual_digest = match canonical_targets_sha256(&remote_targets) {
            Ok(d) => d,
            Err(_) => {
                return RemoteExecOutcome {
                    status: RemoteOpStatus::RejectedByAgent,
                    local_remediation_id: Some(local_remediation_id),
                    rollback_triggered: false,
                    reboot_required: false,
                    summary: "failed to compute local target digest".to_string(),
                };
            }
        };
        if actual_digest != expected_targets_sha256 {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RejectedByAgent,
                local_remediation_id: Some(local_remediation_id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "local patch target digest mismatch".to_string(),
            };
        }
        let eligible = matches!(
            rec.state,
            RemediationState::Executed | RemediationState::Verified | RemediationState::Failed
        );
        let Some(tx) = rec.tx_id.filter(|_| eligible) else {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RejectedByAgent,
                local_remediation_id: Some(local_remediation_id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "local patch record not eligible for rollback".to_string(),
            };
        };
        if audit
            .emit_remediation(
                "patch_rollback_initiated",
                None,
                local_remediation_id,
                None,
                reason,
            )
            .is_err()
        {
            return RemoteExecOutcome {
                status: RemoteOpStatus::Failed,
                local_remediation_id: Some(local_remediation_id),
                rollback_triggered: false,
                reboot_required: false,
                summary: "audit write failed before rollback".to_string(),
            };
        }

        let tx_s = tx.to_string();
        let undone = matches!(self.helper_run(&["undo", &tx_s]), Some((true, _)));
        let mut restored = false;
        if undone {
            let mut now_nevra = Vec::new();
            let mut ok = true;
            for t in &rec.proposal.targets {
                match self.installed(&t.name) {
                    Ok(v) => now_nevra.extend(v.into_iter().map(|(n, _)| n)),
                    Err(_) => ok = false,
                }
            }
            let mut want = rec.pre_upgrade_nevra.clone();
            want.sort();
            now_nevra.sort();
            restored = ok && want == now_nevra;
        }
        let Some(j) = self.find(local_remediation_id) else {
            return RemoteExecOutcome {
                status: RemoteOpStatus::RollbackFailed,
                local_remediation_id: Some(local_remediation_id),
                rollback_triggered: true,
                reboot_required: false,
                summary: format!("manual recovery required: review dnf5 history info {tx}"),
            };
        };
        let r = &mut self.data.records[j];
        r.updated_at = now;
        if restored {
            r.state = RemediationState::RolledBack;
            r.reason = sanitise_summary(reason, MAX_SUMMARY_CHARS);
            let _ = audit.emit_remediation(
                "patch_rollback_completed",
                None,
                local_remediation_id,
                None,
                "rollback completed",
            );
            let _ = self.persist(now);
            RemoteExecOutcome {
                status: RemoteOpStatus::RolledBack,
                local_remediation_id: Some(local_remediation_id),
                rollback_triggered: true,
                reboot_required: false,
                summary: "package patch rolled back and verified".to_string(),
            }
        } else {
            let msg = format!("manual recovery required: review dnf5 history info {tx}");
            r.state = RemediationState::RollbackFailed;
            r.reason = sanitise_summary(&msg, MAX_SUMMARY_CHARS);
            let _ = audit.emit_remediation(
                "patch_rollback_failed",
                None,
                local_remediation_id,
                None,
                "rollback failed; manual recovery required",
            );
            let _ = self.persist(now);
            RemoteExecOutcome {
                status: RemoteOpStatus::RollbackFailed,
                local_remediation_id: Some(local_remediation_id),
                rollback_triggered: true,
                reboot_required: false,
                summary: msg,
            }
        }
    }
}

/// Wire item for list/show (`vector = package_patch`, evidence = summary).
pub fn wire_item(r: &PatchRecord) -> RemediationWireItem {
    let pkgs: Vec<String> = r
        .proposal
        .targets
        .iter()
        .map(|t| format!("{}>={}", t.name, t.fixed_evr))
        .collect();
    let mut ev = format!("pkgs={}", pkgs.join(","));
    if let Some(tx) = r.tx_id {
        ev.push_str(&format!(" tx={tx}"));
    }
    if r.reboot_required {
        ev.push_str(" reboot_required=1");
    }
    RemediationWireItem {
        id: r.id,
        state: r.state as u8,
        risk_score: 0,
        source: Ipv4Addr::UNSPECIFIED,
        protocol: 0,
        port: 0,
        duration_secs: 0,
        vector: "package_patch".to_string(),
        evidence: sanitise_summary(&ev, 256),
    }
}

/// True when a `/proc/<pid>/status` text shows an effective uid other than
/// 0 and no `CAP_DAC_OVERRIDE` (bit 1) / `CAP_SYS_ADMIN` (bit 21) (D-020-01).
pub fn least_privilege_ok(status: &str) -> bool {
    let uid_ok = status
        .lines()
        .find_map(|l| l.strip_prefix("Uid:"))
        .and_then(|r| r.split_whitespace().nth(1)?.parse::<u32>().ok())
        .is_some_and(|euid| euid != 0);
    let caps_ok = status
        .lines()
        .find_map(|l| l.strip_prefix("CapEff:"))
        .and_then(|r| u64::from_str_radix(r.trim(), 16).ok())
        .is_some_and(|m| m & ((1 << 1) | (1 << 21)) == 0);
    uid_ok && caps_ok
}

#[cfg(test)]
mod remediation_patch_store {
    use super::*;

    fn rec(id: u64) -> PatchRecord {
        PatchRecord {
            id,
            proposal: PatchProposal::new(
                vec![PatchTarget {
                    name: "openssl".into(),
                    fixed_evr: "1:3.2.1-2.fc44".into(),
                }],
                true,
            )
            .unwrap(),
            state: RemediationState::Executed,
            created_at: 10,
            updated_at: 20,
            actor_uid: Some(1000),
            reason: "a|b\nc".into(),
            applied_at: Some(15),
            verified_at: None,
            pre_upgrade_nevra: vec!["openssl-1:3.2.0-1.fc44.x86_64".into()],
            tx_id: Some(99),
            reboot_required: true,
        }
    }

    #[test]
    fn roundtrip_and_validation() {
        let data = PatchData {
            next_id: 5,
            records: vec![rec(1), rec(2)],
        };
        let parsed = parse(&serialize(&data)).unwrap();
        assert_eq!(parsed.records.len(), 2);
        assert_eq!(parsed.records[0].tx_id, Some(99));
        assert_eq!(parsed.records[0].proposal, data.records[0].proposal);
        assert!(parse("garbage").is_none());
        // denylisted target smuggled into a store file is rejected fail-closed
        let bad = serialize(&data).replace("openssl=1:3.2.1-2.fc44", "kernel=1:3.2.1-2.fc44");
        assert!(parse(&bad).is_none());
    }

    #[test]
    fn prune_caps_and_retention() {
        let mut data = PatchData::default();
        for i in 1..=1_005u64 {
            let mut r = rec(i);
            r.state = RemediationState::RolledBack;
            r.updated_at = 1_000_000;
            data.records.push(r);
        }
        PatchStore::prune(&mut data, 1_000_001);
        assert_eq!(data.records.len(), MAX_PATCH_RECORDS);
        PatchStore::prune(&mut data, 1_000_000 + PATCH_RETENTION_SECS + 1);
        assert!(data.records.is_empty());
    }
}
