//! Privileged IPC channel (TASK-011, D13-011).
//!
//! Filesystem Unix-domain socket, one length-framed request per
//! connection (codec in `retris-core::ipc`). The caller is
//! authenticated from the kernel (`SO_PEERCRED` at accept; body
//! claims are never trusted) and authorized per request against
//! daemon-held config policy, default-deny. The firewall flow is
//! fail-closed (AC13): intent audit before exec; a post-apply
//! audit failure rolls the element back; every refusal and
//! failure is audited.
//!
//! Invariant (AC3): nothing in the scan loop calls into this
//! module. The only caller of the firewall apply path is an
//! operator's explicit request handled here.

use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
#[allow(clippy::disallowed_types)]
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use retris_core::ipc::{
    decode_any_request, encode_remediation_response, encode_response, FirewallOp, IpcRequest,
    OpResponse, RemediationResponse, Request, ACK_DENIED, ACK_FAILED, ACK_INVALID, ACK_OK,
    MAX_REQUEST_BYTES,
};
use retris_core::{
    add_element_argv, delete_element_argv, ensure_chain_argv, ensure_rule_argv, ensure_set_argv,
    ensure_table_argv, list_set_argv, list_table_argv, listed_contains, listed_contains_triple,
    parse_listed_elements, parse_own_ipv4_addrs, table_has_enforcement_rule, validate_block,
    BlockRequest, DaemonConfig, Error, FirewallContext, JsonlContext, JsonlEvent, LockoutContext,
    MAX_NFT_OUTPUT_BYTES, PROD_NFT_PATH,
};
use retrisd::remediation::{RemediationAuditSink, RemediationCoordinator};

use crate::{emit_audit, source_root, Output};

/// Authorized-operator group (privilege-model PD12): its members
/// plus root may connect; membership alone authorizes nothing —
/// every request is still checked against policy.
pub const OPERATOR_GROUP: &str = "retris-operators";

/// Capability bit for CAP_NET_ADMIN in `/proc/self/status` CapEff.
const CAP_NET_ADMIN_BIT: u64 = 1 << 12;

/// Hard exec timeout for one `nft` invocation (TASK-011 spec).
const NFT_EXEC_TIMEOUT: Duration = Duration::from_secs(10);
/// Per-connection read timeout (IPC design §10).
const READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Kernel credentials of a connected peer (`SO_PEERCRED`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerCred {
    pub pid: i32,
    pub uid: u32,
    pub gid: u32,
}

#[repr(C)]
struct UCred {
    pid: i32,
    uid: u32,
    gid: u32,
}

extern "C" {
    fn getsockopt(fd: i32, level: i32, optname: i32, optval: *mut u8, optlen: *mut u32) -> i32;
}

/// Returns the peer credentials of `stream` from the kernel.
///
/// `peer_cred()` is still unstable in std (issue #42839), so this
/// is the one `unsafe` call in the workspace: a single
/// `getsockopt(SOL_SOCKET, SO_PEERCRED)` into a fixed-size struct
/// mirroring the kernel's `struct ucred`.
/// ponytail: replace with `stream.peer_cred()` when it stabilizes.
#[allow(clippy::disallowed_methods)]
pub fn peer_cred(stream: &UnixStream) -> Option<PeerCred> {
    // SAFETY: `cred` is a valid, writable buffer of exactly the
    // kernel's ucred size; the fd is owned by `stream` for the
    // duration of the call.
    unsafe {
        let mut cred = UCred {
            pid: 0,
            uid: 0,
            gid: 0,
        };
        let mut len = u32::try_from(std::mem::size_of::<UCred>()).ok()?;
        let rc = getsockopt(
            stream.as_raw_fd(),
            1,  // SOL_SOCKET
            17, // SO_PEERCRED
            &mut cred as *mut UCred as *mut u8,
            &mut len,
        );
        if rc != 0 {
            return None;
        }
        Some(PeerCred {
            pid: cred.pid,
            uid: cred.uid,
            gid: cred.gid,
        })
    }
}

/// Parses the `Groups:` line of `/proc/<pid>/status` text.
pub fn parse_status_groups(status: &str) -> Vec<u32> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("Groups:") {
            return rest
                .split_whitespace()
                .filter_map(|g| g.parse::<u32>().ok())
                .collect();
        }
    }
    Vec::new()
}

/// Reads the peer's supplementary groups from
/// `<source_root>/<pid>/status`. Empty on any failure (fail
/// closed: an uninspectable caller is authorized only if it is
/// root, checked separately).
pub fn peer_groups(source_root: &Path, pid: i32) -> Vec<u32> {
    if pid <= 0 {
        return Vec::new();
    }
    let path = source_root.join(pid.to_string()).join("status");
    match std::fs::read_to_string(path) {
        Ok(content) => parse_status_groups(&content),
        Err(_) => Vec::new(),
    }
}

/// Resolves whether `uid` is root or a member of
/// `operator_group`, from `/etc/group` membership (primary gid
/// or supplementary groups), without a libc/nss dependency.
pub fn is_authorized_caller(
    cred: &PeerCred,
    peer_groups: &[u32],
    group_file: &str,
    operator_group: &str,
) -> bool {
    if cred.uid == 0 {
        return true;
    }
    let operator_gid = group_file.lines().find_map(|line| {
        let mut parts = line.split(':');
        let name = parts.next()?;
        let _passwd = parts.next()?;
        let gid = parts.next()?;
        if name == operator_group {
            gid.parse::<u32>().ok()
        } else {
            None
        }
    });
    match operator_gid {
        Some(gid) => cred.gid == gid || peer_groups.contains(&gid),
        None => false,
    }
}

/// Parses `/proc/self/status` `CapEff:` (hex mask) from text.
pub fn parse_cap_eff(status: &str) -> Option<u64> {
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            return rest
                .split_whitespace()
                .next()
                .and_then(|v| u64::from_str_radix(v, 16).ok());
        }
    }
    None
}

/// Effective capability mask of this process (`/proc/self`).
pub fn self_cap_eff(source_root: &Path) -> Option<u64> {
    let content = std::fs::read_to_string(source_root.join("self").join("status")).ok()?;
    parse_cap_eff(&content)
}

/// True when this process holds CAP_NET_ADMIN (D13-011:
/// ambient/file capability on the dedicated account). Without
/// it every privileged operation is denied and audited.
///
/// Debug-only test seam (same pattern as `RETRIS_TEST_PROC_ROOT`
/// in `main.rs`): `RETRIS_TEST_CAP_NET_ADMIN=1` reports the
/// capability so stub-nft integration tests can exercise the
/// apply path without root. Compiled out of release builds.
pub fn has_net_admin(source_root: &Path) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var("RETRIS_TEST_CAP_NET_ADMIN").as_deref() == Ok("1") {
        return true;
    }
    self_cap_eff(source_root).is_some_and(|mask| mask & CAP_NET_ADMIN_BIT != 0)
}

/// Builds a daemon audit event with an empty (skipped) context.
fn audit_event(event_type: &str, fw: FirewallContext) -> JsonlEvent {
    JsonlEvent {
        timestamp: retris_core::iso8601_pub(retris_core::current_timestamp_pub()),
        event_type: event_type.to_string(),
        rule_id: None,
        severity: None,
        summary: None,
        firewall: Some(fw),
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

fn fw_context(actor_uid: Option<u32>, req: &BlockRequest) -> FirewallContext {
    FirewallContext {
        actor_uid,
        source: req.source.to_string(),
        protocol: req.protocol.name().to_string(),
        port: req.port,
        duration_secs: req.duration_secs,
    }
}

/// Runs one nft argv (vector exec, no shell) with the hard exec
/// timeout and the 1 MiB output cap. Returns stdout on success;
/// every failure (absent binary, timeout, non-zero exit,
/// oversized output) is a backend error — never partial success.
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
fn run_nft(nft_path: &Path, argv: &[String]) -> Result<String, ()> {
    let mut child = Command::new(nft_path)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ())?;
    // Read stdout off the child on a side thread so a hanging
    // nft cannot block the caller past the exec timeout.
    let mut out_pipe = child.stdout.take().ok_or(())?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match out_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > MAX_NFT_OUTPUT_BYTES {
                        // Cap exceeded: stop reading; the caller
                        // treats oversized output as failure.
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        buf
    });
    let deadline = std::time::Instant::now() + NFT_EXEC_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return Err(()),
        }
    };
    let buf = reader.join().map_err(|_| ())?;
    if buf.len() > MAX_NFT_OUTPUT_BYTES || !status.success() {
        return Err(());
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

/// Ensures table/chain/set exist and the enforcement rule is
/// present exactly once. Tables, chains, and sets are idempotent
/// under `add`; the rule is added only when read-back shows it
/// absent (duplicate `add rule` would stack duplicates).
fn ensure_structure(nft_path: &Path) -> Result<(), ()> {
    run_nft(nft_path, &ensure_table_argv())?;
    run_nft(nft_path, &ensure_chain_argv())?;
    run_nft(nft_path, &ensure_set_argv())?;
    let table = run_nft(nft_path, &list_table_argv())?;
    if !table_has_enforcement_rule(&table) {
        run_nft(nft_path, &ensure_rule_argv())?;
    }
    Ok(())
}

/// Builds the lockout context from the live socket table and
/// routing state under `root`: peers of ESTABLISHED connections
/// owned by an sshd process, plus the host's own addresses from
/// `net/fib_trie`. Never from the environment.
fn lockout_context(root: &Path) -> LockoutContext {
    let mut ctx = LockoutContext::default();
    let mut udp_state = std::collections::BTreeMap::new();
    if let Ok(scan) = retris_core::scan_connections(root, &mut udp_state) {
        for c in &scan.connections {
            if c.is_listen {
                continue;
            }
            let is_sshd = c.comm.as_deref().is_some_and(|comm| {
                comm == "sshd" || comm.starts_with("sshd-") || comm.starts_with("sshd:")
            });
            if is_sshd {
                if let retris_core::SocketProtocol::Tcp | retris_core::SocketProtocol::Tcp6 =
                    c.protocol
                {
                    if let std::net::IpAddr::V4(peer) = c.remote_addr {
                        if !ctx.ssh_peers.contains(&peer) {
                            ctx.ssh_peers.push(peer);
                        }
                    }
                }
            }
        }
    }
    if let Ok(fib) = std::fs::read_to_string(root.join("net").join("fib_trie")) {
        ctx.own_addrs = parse_own_ipv4_addrs(&fib);
    }
    ctx
}

/// The fail-closed privileged flow (AC13). `audit` is the shared
/// audit output; a failure to write the intent record aborts
/// before any exec. Returns the ack code for the reply.
///
/// Flow:
/// 1. intent audit (`<op>_intent`) — failure here means ZERO nft
///    invocations and an ACK_FAILED reply.
/// 2. capability + lockout/validation prechecks — failure audits
///    `firewall_failed` and denies.
/// 3. ensure structure, apply/delete, read-back verify.
/// 4. outcome audit (`firewall_applied`/`firewall_removed`) —
///    failure after a successful apply rolls the element back
///    and audits `firewall_failed` best-effort.
fn handle_firewall_op(
    config: &DaemonConfig,
    root: &Path,
    audit: &Arc<Mutex<Output>>,
    cred: &PeerCred,
    req: &Request,
) -> u8 {
    let block = BlockRequest {
        source: req.source,
        protocol: req.protocol,
        port: req.port,
        duration_secs: req.duration_secs,
    };
    let nft_path = std::path::PathBuf::from(
        config
            .nft_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .unwrap_or(PROD_NFT_PATH),
    );
    let is_apply = req.op == FirewallOp::Apply;
    let intent_type = if is_apply {
        "firewall_applied_intent"
    } else {
        "firewall_removed_intent"
    };
    let fail_type = "firewall_failed";

    // Step 1: intent audit, fail-closed.
    {
        let mut out = match audit.lock() {
            Ok(g) => g,
            Err(_) => return ACK_FAILED,
        };
        if emit_audit(
            &mut out,
            &audit_event(intent_type, fw_context(Some(cred.uid), &block)),
        )
        .is_err()
        {
            return ACK_FAILED;
        }
    }

    let fail = |audit: &Arc<Mutex<Output>>| -> u8 {
        if let Ok(mut out) = audit.lock() {
            let _ = emit_audit(
                &mut out,
                &audit_event(fail_type, fw_context(Some(cred.uid), &block)),
            );
        }
        ACK_FAILED
    };

    // Step 2: capability + validation prechecks (no mutation yet).
    if !config.firewall_control_enabled || !has_net_admin(root) {
        return fail(audit);
    }
    let ctx = lockout_context(root);
    if validate_block(&block, &ctx).is_err() {
        return fail(audit);
    }
    if !nft_path.is_file() {
        return fail(audit);
    }

    // Step 3: structure + mutation + read-back.
    if ensure_structure(&nft_path).is_err() {
        return fail(audit);
    }
    let applied_now = if is_apply {
        // Refresh of an existing element is a deliberate, audited
        // re-block (AC6): `add element` refreshes its timeout.
        if run_nft(&nft_path, &add_element_argv(&block)).is_err() {
            return fail(audit);
        }
        true
    } else {
        // Remove: the element must exist (AC6). Read back first;
        // a missing element is a clean, audited failure.
        let before = match run_nft(&nft_path, &list_set_argv()) {
            Ok(out) => match parse_listed_elements(&out) {
                Ok(els) => els,
                Err(_) => return fail(audit),
            },
            Err(()) => return fail(audit),
        };
        if !listed_contains_triple(&before, &block) {
            return fail(audit);
        }
        if run_nft(&nft_path, &delete_element_argv(&block)).is_err() {
            return fail(audit);
        }
        false
    };
    // Read-back verification (AC1/AC10).
    let after = match run_nft(&nft_path, &list_set_argv()) {
        Ok(out) => match parse_listed_elements(&out) {
            Ok(els) => els,
            Err(_) => return fail(audit),
        },
        Err(()) => return fail(audit),
    };
    let verified = if is_apply {
        listed_contains(&after, &block)
    } else {
        !listed_contains_triple(&after, &block)
    };
    if !verified {
        if is_apply {
            let _ = run_nft(&nft_path, &delete_element_argv(&block)); // roll back
        }
        return fail(audit);
    }

    // Step 4: outcome audit. Failure after apply rolls back (AC13).
    let done_type = if is_apply {
        "firewall_applied"
    } else {
        "firewall_removed"
    };
    let mut out = match audit.lock() {
        Ok(g) => g,
        Err(_) => {
            if applied_now {
                let _ = run_nft(&nft_path, &delete_element_argv(&block));
            }
            return ACK_FAILED;
        }
    };
    if emit_audit(
        &mut out,
        &audit_event(done_type, fw_context(Some(cred.uid), &block)),
    )
    .is_err()
    {
        drop(out);
        if applied_now {
            let _ = run_nft(&nft_path, &delete_element_argv(&block));
        }
        return fail(audit);
    }
    ACK_OK
}

/// Best-effort reap of expired residue (AC/task scope): elements
/// whose kernel timeout has elapsed are already inert; this only
/// deletes residue kubelet-side and audits `firewall_expired`
/// once per element. Runs on IPC-thread startup alongside the
/// pre-existing-element report. Never creates a block.
fn reap_expired(config: &DaemonConfig, audit: &Arc<Mutex<Output>>) {
    let nft_path = std::path::PathBuf::from(
        config
            .nft_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .unwrap_or(PROD_NFT_PATH),
    );
    if !nft_path.is_file() {
        return;
    }
    let table = match run_nft(&nft_path, &list_table_argv()) {
        Ok(t) => t,
        Err(()) => return,
    };
    let elements = match parse_listed_elements(&table) {
        Ok(els) => els,
        Err(_) => return,
    };
    for el in &elements {
        if el.has_timeout {
            continue; // still live (or about to expire): inert already
        }
        // An element without a readable timeout is residue from
        // an expired entry the kernel has not yet GC'd on read.
        let block = BlockRequest {
            source: el.source,
            protocol: el.protocol,
            port: el.port,
            duration_secs: 0,
        };
        let _ = run_nft(&nft_path, &delete_element_argv(&block));
        if let Ok(mut out) = audit.lock() {
            let _ = emit_audit(
                &mut out,
                &audit_event(
                    "firewall_expired",
                    FirewallContext {
                        actor_uid: None,
                        source: el.source.to_string(),
                        protocol: el.protocol.name().to_string(),
                        port: el.port,
                        duration_secs: 0,
                    },
                ),
            );
        }
    }
}

/// Spawns the IPC thread. Returns immediately; the thread owns
/// the listener for the process lifetime. Binding failure is
/// logged to stderr and the daemon continues detection-only —
/// the privileged channel never takes the scan loop down with it.
pub fn spawn(
    config: &DaemonConfig,
    socket_path: String,
    audit_output: Output,
    remediation: Option<Arc<Mutex<RemediationCoordinator>>>,
) {
    let config = config.clone();
    let audit = Arc::new(Mutex::new(audit_output));
    std::thread::spawn(move || {
        if let Err(e) = serve(&config, &socket_path, &audit, remediation.as_ref()) {
            eprintln!("error: ipc listener failed: {e}");
        }
    });
}

struct IpcRemedAudit<'a>(&'a Arc<Mutex<Output>>);

impl RemediationAuditSink for IpcRemedAudit<'_> {
    fn emit_remediation(
        &mut self,
        event_type: &str,
        actor_uid: Option<u32>,
        remediation_id: u64,
        block: Option<&BlockRequest>,
        summary: &str,
    ) -> retris_core::Result<()> {
        let mut out = self
            .0
            .lock()
            .map_err(|_| Error::internal("audit lock poisoned"))?;
        let fw = block.map(|b| fw_context(actor_uid, b));
        let mut ev = audit_event(
            event_type,
            fw.unwrap_or(FirewallContext {
                actor_uid,
                source: String::new(),
                protocol: String::new(),
                port: 0,
                duration_secs: 0,
            }),
        );
        ev.rule_id = Some(format!("remediation_id={remediation_id}"));
        let _ = summary;
        emit_audit(&mut out, &ev)
    }
}

fn serve(
    config: &DaemonConfig,
    socket_path: &str,
    audit: &Arc<Mutex<Output>>,
    remediation: Option<&Arc<Mutex<RemediationCoordinator>>>,
) -> Result<(), Error> {
    let path = Path::new(socket_path);
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            let _ = std::fs::create_dir_all(parent);
        }
    }
    // Remove a stale socket from a previous daemon instance.
    let _ = std::fs::remove_file(path);
    let listener =
        UnixListener::bind(path).map_err(|_| Error::internal("cannot bind ipc socket"))?;
    // Socket file mode 0660 with the daemon account as owner; the
    // directory permissions are the administrator's install-time
    // responsibility (privilege-model §6).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o660));
    }
    listener
        .set_nonblocking(true)
        .map_err(|_| Error::internal("cannot configure ipc socket"))?;

    reap_expired(config, audit);

    let root = source_root();
    for stream in listener.incoming() {
        match stream {
            Ok(stream) => {
                let _ = handle_connection(config, &root, audit, remediation, stream);
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(50));
                continue;
            }
            Err(_) => {
                std::thread::sleep(Duration::from_millis(50));
            }
        }
    }
    Ok(())
}

/// Handles one connection: authenticate at accept (before any
/// byte is read), then one request, one response. Authentication
/// failure closes immediately with no reply text (IPC §7) and an
/// audited refusal when the peer identity is known.
fn handle_connection(
    config: &DaemonConfig,
    root: &Path,
    audit: &Arc<Mutex<Output>>,
    remediation: Option<&Arc<Mutex<RemediationCoordinator>>>,
    mut stream: UnixStream,
) -> Result<(), ()> {
    let _ = stream.set_read_timeout(Some(READ_TIMEOUT));
    let _ = stream.set_write_timeout(Some(READ_TIMEOUT));

    let cred = match peer_cred(&stream) {
        Some(c) => c,
        None => return Ok(()),
    };
    let groups = peer_groups(root, cred.pid);
    let group_file = std::fs::read_to_string("/etc/group").unwrap_or_default();
    // Debug-only test seam (same pattern as `RETRIS_TEST_PROC_ROOT`):
    // `RETRIS_TEST_OPERATOR_UID=<uid>` authorizes exactly that real
    // kernel uid so stub-nft integration tests run unprivileged.
    // Compiled out of release builds.
    #[cfg(debug_assertions)]
    let test_uid_ok = std::env::var("RETRIS_TEST_OPERATOR_UID")
        .ok()
        .and_then(|v| v.parse::<u32>().ok())
        .is_some_and(|u| u == cred.uid);
    #[cfg(not(debug_assertions))]
    let test_uid_ok = false;
    if !test_uid_ok && !is_authorized_caller(&cred, &groups, &group_file, OPERATOR_GROUP) {
        // Audited refusal; no request bytes were read.
        if let Ok(mut out) = audit.lock() {
            let _ = emit_audit(
                &mut out,
                &audit_event(
                    "firewall_failed",
                    FirewallContext {
                        actor_uid: Some(cred.uid),
                        source: String::new(),
                        protocol: String::new(),
                        port: 0,
                        duration_secs: 0,
                    },
                ),
            );
        }
        return Ok(());
    }

    // Read exactly one frame: 4-byte length, then the body.
    // A length above the cap ends the connection without
    // allocating for it (IPC §10).
    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_err() {
        return Ok(());
    }
    let total = u32::from_be_bytes(len_buf) as usize;
    if total == 0 || total > MAX_REQUEST_BYTES {
        let _ = stream.write_all(&encode_response(&OpResponse {
            request_id: 0,
            ack: ACK_INVALID,
        }));
        return Ok(());
    }
    let mut frame = vec![0u8; 4 + total];
    frame[..4].copy_from_slice(&len_buf);
    if stream.read_exact(&mut frame[4..]).is_err() {
        return Ok(());
    }

    let req = match decode_any_request(&frame) {
        Ok(r) => r,
        Err(_) => {
            let _ = stream.write_all(&encode_response(&OpResponse {
                request_id: 0,
                ack: ACK_INVALID,
            }));
            return Ok(());
        }
    };

    match req {
        IpcRequest::Firewall(fw_req) => {
            let ack = handle_firewall_op(config, root, audit, &cred, &fw_req);
            let _ = stream.write_all(&encode_response(&OpResponse {
                request_id: fw_req.request_id,
                ack,
            }));
        }
        IpcRequest::ProposePatch(pp_req) => {
            let resp = match remediation {
                Some(coord_lock) => match coord_lock.lock() {
                    Ok(mut coord) => {
                        let now = retris_core::current_timestamp_pub();
                        let mut sink = IpcRemedAudit(audit);
                        coord.handle_propose_patch(cred.uid, &pp_req, now, &mut sink)
                    }
                    Err(_) => RemediationResponse {
                        request_id: pp_req.request_id,
                        ack: ACK_FAILED,
                        items: Vec::new(),
                    },
                },
                None => RemediationResponse {
                    request_id: pp_req.request_id,
                    ack: ACK_DENIED,
                    items: Vec::new(),
                },
            };
            let _ = stream.write_all(&encode_remediation_response(&resp));
        }
        IpcRequest::Remediation(rem_req) => {
            let resp = match remediation {
                Some(coord_lock) => match coord_lock.lock() {
                    Ok(mut coord) => {
                        let now = retris_core::current_timestamp_pub();
                        let mut sink = IpcRemedAudit(audit);
                        coord.handle_ipc(cred.uid, root, &rem_req, now, &mut sink)
                    }
                    Err(_) => RemediationResponse {
                        request_id: rem_req.request_id,
                        ack: ACK_FAILED,
                        items: Vec::new(),
                    },
                },
                None => RemediationResponse {
                    request_id: rem_req.request_id,
                    ack: ACK_DENIED,
                    items: Vec::new(),
                },
            };
            let _ = stream.write_all(&encode_remediation_response(&resp));
        }
    }
    let _ = stream.flush();
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn peer_cred_round_trip() {
        let (a, b) = UnixStream::pair().unwrap();
        let ca = peer_cred(&a).expect("peer cred");
        let cb = peer_cred(&b).expect("peer cred");
        assert_eq!(ca, cb);
        assert!(ca.pid > 0);
    }

    #[test]
    fn groups_parsing() {
        let status = "Name:\ttest\nUid:\t1000\t1000\t1000\t1000\nGroups:\t10 18 1000 1001\n";
        assert_eq!(parse_status_groups(status), vec![10, 18, 1000, 1001]);
        assert!(parse_status_groups("Name:\tx\n").is_empty());
    }

    #[test]
    fn operator_group_authorization() {
        let groups_file = "root:x:0:\nwheel:x:10:hung\nretris-operators:x:990:hung,alice\n";
        let root = PeerCred {
            pid: 1,
            uid: 0,
            gid: 0,
        };
        assert!(is_authorized_caller(
            &root,
            &[],
            groups_file,
            OPERATOR_GROUP
        ));
        let member_supplementary = PeerCred {
            pid: 2,
            uid: 1000,
            gid: 1000,
        };
        assert!(is_authorized_caller(
            &member_supplementary,
            &[10, 990],
            groups_file,
            OPERATOR_GROUP
        ));
        let member_primary = PeerCred {
            pid: 3,
            uid: 1001,
            gid: 990,
        };
        assert!(is_authorized_caller(
            &member_primary,
            &[],
            groups_file,
            OPERATOR_GROUP
        ));
        let outsider = PeerCred {
            pid: 4,
            uid: 1002,
            gid: 1002,
        };
        assert!(!is_authorized_caller(
            &outsider,
            &[1002],
            groups_file,
            OPERATOR_GROUP
        ));
        // group missing from the database: fail closed
        assert!(!is_authorized_caller(
            &member_supplementary,
            &[990],
            "wheel:x:10:hung\n",
            OPERATOR_GROUP
        ));
    }

    #[test]
    fn cap_eff_parsing() {
        let status = "Name:\tretrisd\nCapEff:\t0000000000001000\n";
        assert_eq!(parse_cap_eff(status), Some(0x1000));
        assert!(parse_cap_eff(status).unwrap() & CAP_NET_ADMIN_BIT != 0);
        let none = "Name:\tretrisd\nCapEff:\t0000000000000000\n";
        assert_eq!(parse_cap_eff(none), Some(0));
        assert!(parse_cap_eff("Name:\tx\n").is_none());
    }

    #[test]
    fn status_cap_parsing() {
        let dir = std::env::temp_dir().join(format!("retris-ipc-test-{}", std::process::id()));
        let self_dir = dir.join("self");
        std::fs::create_dir_all(&self_dir).unwrap();
        std::fs::write(self_dir.join("status"), "CapEff:\t0000000000001000\n").unwrap();
        assert!(has_net_admin(&dir));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
