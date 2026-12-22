//! Typed, pull-only, Ed25519-signed T4 remote operations (TASK-040 / M5 v3).
//!
//! Pure std + `ed25519-dalek` + `serde_json` (`0` new Cargo dependencies, `0` `unsafe`).
//! Trust domain is strictly separated from both HMAC ingest secrets and T2 policy signing
//! (`RETRIS-REMOTE-OP-V1` header + disjoint pinned public keys).

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::net::Ipv4Addr;
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::cloud::policy::{
    decode_lower_hex_n, parse_strict_key_id, parse_strict_lowercase_hex_32,
    parse_strict_lowercase_hex_64, parse_strict_lowercase_uuid, parse_strict_lowercase_uuid_v4,
    parse_strict_utc_secs, read_pinned_tenant_id_readonly as read_policy_pinned_tenant_id,
};
use crate::error::{Error, ErrorKind, Result};
use crate::remediation::patch::{is_protected, MAX_PATCH_PACKAGES, MAX_RPM_IDENT_CHARS};
use crate::vuln::sha256::sha256_hex;
use crate::vuln::sync::format_rfc3339_utc;

pub const REMOTE_OP_SCHEMA_VERSION: u32 = 1;
pub const MAX_REMOTE_OP_ENVELOPE_BYTES: usize = 16_384;
/// 1 MiB pre-read and pre-write cap so 500 worst-case escaped UTF-8 records fit with headroom.
pub const MAX_REMOTE_OP_STATE_BYTES: usize = 1_048_576;
pub const MAX_REMOTE_OP_RECORDS: usize = 500;
pub const MAX_REMOTE_OP_SIGNING_KEYS: usize = 4;
pub const REMOTE_OP_MAX_TTL_SECS: i64 = 3_600;
pub const REMOTE_OP_FUTURE_SKEW_SECS: i64 = 300;
pub const REMOTE_OP_REPLAY_GRACE_SECS: i64 = 600;
pub const REMOTE_OP_PRUNE_AGE_SECS: i64 = 30 * 86_400;
pub const REMOTE_OP_MAX_SUMMARY_CHARS: usize = 256;
pub const REMOTE_OP_STATE_FILE: &str = "remote-ops.state";
pub const REMOTE_OP_LOCK_FILE: &str = "remote-ops.state.lock";
pub const MIN_REMOTE_BLOCK_DURATION_SECS: u32 = 60;
pub const MAX_REMOTE_BLOCK_DURATION_SECS: u32 = 86_400;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86_64",
        target_arch = "x86",
        target_arch = "riscv64",
        target_arch = "s390x"
    )
))]
const LINUX_O_NOFOLLOW: i32 = 0o400_000;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64",
        target_arch = "mips",
        target_arch = "mips64"
    )
))]
const LINUX_O_NOFOLLOW: i32 = 0o100_000;

/// Strict lowercase 32-char hex parser (16-byte CSPRNG nonce).
pub fn parse_strict_lowercase_hex_16(s: &str) -> Result<[u8; 16]> {
    decode_lower_hex_n::<16>(s)
}

/// Validates printable UTF-8 text: rejects C0 (0x00..=0x1F), C1 (0x7F..=0x9F), U+2028, and U+2029.
pub fn is_safe_printable_text(s: &str, min_chars: usize, max_chars: usize) -> bool {
    let count = s.chars().count();
    if count < min_chars || count > max_chars {
        return false;
    }
    s.chars()
        .all(|c| !c.is_control() && c != '\u{2028}' && c != '\u{2029}')
}

/// Sanitizes an agent summary to at most `REMOTE_OP_MAX_SUMMARY_CHARS` safe printable chars.
pub fn sanitize_remote_summary(raw: &str) -> String {
    let mut out = String::new();
    for ch in raw.chars() {
        if out.chars().count() >= REMOTE_OP_MAX_SUMMARY_CHARS {
            break;
        }
        if ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}' {
            out.push(' ');
        } else {
            out.push(ch);
        }
    }
    out.trim().to_string()
}

/// Parses canonical dotted-quad IPv4 with zero leading zeros (exact round-trip check).
pub fn parse_canonical_ipv4(s: &str) -> Result<Ipv4Addr> {
    let ip = Ipv4Addr::from_str(s).map_err(|_| Error::usage("invalid canonical IPv4"))?;
    if ip.to_string() != s {
        return Err(Error::usage("non-canonical IPv4"));
    }
    Ok(ip)
}

/// Exact parity with `retris-core/src/firewall.rs` reserved block ranges.
pub fn is_reserved_block_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, _, _] = ip.octets();
    a == 0 || a == 127 || (a == 169 && b == 254) || a >= 224
}

fn is_valid_rpm_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= MAX_RPM_IDENT_CHARS
        && !name.starts_with('-')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-'))
        && !is_protected(name)
}

/// Strict EVR check rejecting `+1`, `01`, empty epoch, `> u32::MAX`, missing release, or `:` in v/r.
pub fn is_valid_strict_evr(evr: &str) -> bool {
    if evr.is_empty() || evr.len() > MAX_RPM_IDENT_CHARS || evr.starts_with('-') {
        return false;
    }
    if !evr.bytes().all(|b| {
        b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'+' | b'-' | b':' | b'~' | b'^')
    }) {
        return false;
    }
    let rest = match evr.split_once(':') {
        Some((epoch_str, tail)) => {
            if epoch_str.is_empty() || !epoch_str.bytes().all(|b| b.is_ascii_digit()) {
                return false;
            }
            if epoch_str.len() > 1 && epoch_str.starts_with('0') {
                return false;
            }
            if epoch_str.parse::<u32>().is_err() {
                return false;
            }
            tail
        }
        None => evr,
    };
    let Some((version, release)) = rest.rsplit_once('-') else {
        return false;
    };
    !version.is_empty() && !release.is_empty() && !version.contains(':') && !release.contains(':')
}

/// Validate `1..=4` out-of-band pinned lowercase 64-char hex Ed25519 verifying keys.
pub fn validate_remote_op_signing_public_keys(keys: &[String]) -> Result<Vec<VerifyingKey>> {
    if keys.is_empty() || keys.len() > MAX_REMOTE_OP_SIGNING_KEYS {
        return Err(Error::usage(
            "remote_op_signing_public_keys must contain 1..=4 entries",
        ));
    }
    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        let bytes = parse_strict_lowercase_hex_32(k)?;
        let vk = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| Error::usage("invalid remote_op Ed25519 public key"))?;
        out.push(vk);
    }
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemotePatchTarget {
    pub name: String,
    pub fixed_evr: String,
}

/// Strict 4-variant typed allowlist for T4 remote operations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op_type", rename_all = "snake_case", deny_unknown_fields)]
pub enum RemoteOpPayloadV1 {
    TemporaryFirewallBlock {
        source: String,
        protocol: String,
        port: u16,
        duration_secs: u32,
    },
    FirewallUnblock {
        source: String,
        protocol: String,
        port: u16,
    },
    PackagePatch {
        targets: Vec<RemotePatchTarget>,
        exposure_correlated: bool,
    },
    PackagePatchRollback {
        target_operation_id: String,
    },
}

impl RemoteOpPayloadV1 {
    pub fn op_type_str(&self) -> &'static str {
        match self {
            Self::TemporaryFirewallBlock { .. } => "temporary_firewall_block",
            Self::FirewallUnblock { .. } => "firewall_unblock",
            Self::PackagePatch { .. } => "package_patch",
            Self::PackagePatchRollback { .. } => "package_patch_rollback",
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::TemporaryFirewallBlock {
                source,
                protocol,
                port,
                duration_secs,
            } => {
                let ip = parse_canonical_ipv4(source)?;
                if is_reserved_block_ipv4(ip) {
                    return Err(Error::usage("reserved IPv4 disallowed for remote block"));
                }
                if protocol != "tcp" && protocol != "udp" {
                    return Err(Error::usage("invalid protocol"));
                }
                if *port == 0 {
                    return Err(Error::usage("port must be 1..=65535"));
                }
                if !(MIN_REMOTE_BLOCK_DURATION_SECS..=MAX_REMOTE_BLOCK_DURATION_SECS)
                    .contains(duration_secs)
                {
                    return Err(Error::usage("duration_secs out of range 60..=86400"));
                }
                Ok(())
            }
            Self::FirewallUnblock {
                source,
                protocol,
                port,
            } => {
                parse_canonical_ipv4(source)?;
                if protocol != "tcp" && protocol != "udp" {
                    return Err(Error::usage("invalid protocol"));
                }
                if *port == 0 {
                    return Err(Error::usage("port must be 1..=65535"));
                }
                Ok(())
            }
            Self::PackagePatch {
                targets,
                exposure_correlated: _,
            } => {
                if targets.is_empty() || targets.len() > MAX_PATCH_PACKAGES {
                    return Err(Error::usage("package_patch targets count must be 1..=10"));
                }
                let mut seen = BTreeSet::new();
                for t in targets {
                    if !is_valid_rpm_name(&t.name) {
                        return Err(Error::usage("invalid or protected package name"));
                    }
                    if !is_valid_strict_evr(&t.fixed_evr) {
                        return Err(Error::usage("invalid strict EVR"));
                    }
                    if !seen.insert(t.name.as_str()) {
                        return Err(Error::usage("duplicate package target"));
                    }
                }
                Ok(())
            }
            Self::PackagePatchRollback {
                target_operation_id,
            } => {
                parse_strict_lowercase_uuid_v4(target_operation_id)?;
                Ok(())
            }
        }
    }

    /// Compact canonical JSON with ASCII-sorted keys; `targets` sorted by raw ASCII byte order of `name`.
    pub fn canonical_json(&self) -> Result<String> {
        self.validate()?;
        match self {
            Self::TemporaryFirewallBlock {
                source,
                protocol,
                port,
                duration_secs,
            } => Ok(format!(
                r#"{{"duration_secs":{duration_secs},"op_type":"temporary_firewall_block","port":{port},"protocol":{},"source":{}}}"#,
                serde_json::to_string(protocol).map_err(|_| Error::usage("encode failed"))?,
                serde_json::to_string(source).map_err(|_| Error::usage("encode failed"))?,
            )),
            Self::FirewallUnblock {
                source,
                protocol,
                port,
            } => Ok(format!(
                r#"{{"op_type":"firewall_unblock","port":{port},"protocol":{},"source":{}}}"#,
                serde_json::to_string(protocol).map_err(|_| Error::usage("encode failed"))?,
                serde_json::to_string(source).map_err(|_| Error::usage("encode failed"))?,
            )),
            Self::PackagePatch {
                targets,
                exposure_correlated,
            } => {
                let encoded = canonical_targets_json(targets)?;
                Ok(format!(
                    r#"{{"exposure_correlated":{exposure_correlated},"op_type":"package_patch","targets":{encoded}}}"#
                ))
            }
            Self::PackagePatchRollback {
                target_operation_id,
            } => Ok(format!(
                r#"{{"op_type":"package_patch_rollback","target_operation_id":{}}}"#,
                serde_json::to_string(target_operation_id)
                    .map_err(|_| Error::usage("encode failed"))?,
            )),
        }
    }

    pub fn payload_sha256(&self) -> Result<String> {
        Ok(sha256_hex(self.canonical_json()?.as_bytes()))
    }
}

/// Canonical JSON array for patch targets sorted strictly by ASCII bytes of `name`.
pub fn canonical_targets_json(targets: &[RemotePatchTarget]) -> Result<String> {
    let mut sorted: Vec<&RemotePatchTarget> = targets.iter().collect();
    sorted.sort_by(|a, b| a.name.as_bytes().cmp(b.name.as_bytes()));
    let mut parts = Vec::with_capacity(sorted.len());
    for t in sorted {
        let evr_json =
            serde_json::to_string(&t.fixed_evr).map_err(|_| Error::usage("encode failed"))?;
        let name_json =
            serde_json::to_string(&t.name).map_err(|_| Error::usage("encode failed"))?;
        parts.push(format!(r#"{{"fixed_evr":{evr_json},"name":{name_json}}}"#));
    }
    Ok(format!("[{}]", parts.join(",")))
}

/// SHA-256 hex digest of canonical patch targets array (anti-aliasing guard for `package_patch_rollback`).
pub fn canonical_targets_sha256(targets: &[RemotePatchTarget]) -> Result<String> {
    Ok(sha256_hex(canonical_targets_json(targets)?.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRemoteOpV1 {
    pub schema_version: u32,
    pub operation_id: String,
    pub tenant_id: String,
    pub target_host_id: String,
    pub nonce_hex: String,
    pub key_id: String,
    pub approved_at_utc: String,
    pub expires_at_utc: String,
    pub payload: RemoteOpPayloadV1,
    pub signature_ed25519_hex: String,
}

pub fn build_remote_op_signing_message(env: &SignedRemoteOpV1) -> Result<String> {
    if env.schema_version != REMOTE_OP_SCHEMA_VERSION {
        return Err(Error::usage("unsupported remote_op schema_version"));
    }
    let op_id = parse_strict_lowercase_uuid_v4(&env.operation_id)?;
    let tenant_id = parse_strict_lowercase_uuid(&env.tenant_id)?;
    let target_host_id = parse_strict_lowercase_uuid(&env.target_host_id)?;
    parse_strict_lowercase_hex_16(&env.nonce_hex)?;
    let key_id = parse_strict_key_id(&env.key_id)?;
    let approved = parse_strict_utc_secs(&env.approved_at_utc)?;
    let expires = parse_strict_utc_secs(&env.expires_at_utc)?;
    if expires <= approved || expires - approved > REMOTE_OP_MAX_TTL_SECS {
        return Err(Error::usage("invalid remote_op TTL"));
    }
    let payload_sha256 = env.payload.payload_sha256()?;
    Ok(format!(
        "RETRIS-REMOTE-OP-V1\nschema_version={}\noperation_id={op_id}\ntenant_id={tenant_id}\ntarget_host_id={target_host_id}\nnonce_hex={}\nkey_id={key_id}\napproved_at_utc={}\nexpires_at_utc={}\npayload_sha256={payload_sha256}\n",
        env.schema_version, env.nonce_hex, env.approved_at_utc, env.expires_at_utc
    ))
}

pub fn compute_remote_op_envelope_hash_sha256(env: &SignedRemoteOpV1) -> Result<String> {
    Ok(sha256_hex(build_remote_op_signing_message(env)?.as_bytes()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifiedRemoteOp {
    pub envelope: SignedRemoteOpV1,
    pub envelope_hash_sha256: String,
    pub approved_at_unix: i64,
    pub expires_at_unix: i64,
}

/// Strictly verify steps 4a–4e before acquiring any lock or writing state.
pub fn verify_remote_op_envelope(
    raw_bytes: &[u8],
    enrolled_host_id: &str,
    pinned_keys: &[VerifyingKey],
    now_unix: i64,
) -> Result<VerifiedRemoteOp> {
    // 4a. Bounded size
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_REMOTE_OP_ENVELOPE_BYTES {
        return Err(Error::new(ErrorKind::Internal, "envelope_size_invalid"));
    }
    if pinned_keys.is_empty() {
        return Err(Error::new(ErrorKind::Internal, "no_pinned_remote_op_keys"));
    }
    // 4b. Strict schema parse & field validation
    let env: SignedRemoteOpV1 = serde_json::from_slice(raw_bytes)
        .map_err(|_| Error::new(ErrorKind::Internal, "envelope_schema_invalid"))?;
    let msg = build_remote_op_signing_message(&env)
        .map_err(|_| Error::new(ErrorKind::Internal, "envelope_fields_invalid"))?;
    let sig_bytes = parse_strict_lowercase_hex_64(&env.signature_ed25519_hex)
        .map_err(|_| Error::new(ErrorKind::Internal, "envelope_signature_hex_invalid"))?;
    let sig = Signature::from_bytes(&sig_bytes);

    // 4c. Exact lowercase host scope
    if env.target_host_id != enrolled_host_id.to_ascii_lowercase() {
        return Err(Error::new(ErrorKind::Internal, "target_host_mismatch"));
    }

    // 4d. Clock & TTL bounds
    let approved_at_unix = parse_strict_utc_secs(&env.approved_at_utc)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid_approved_at"))?;
    let expires_at_unix = parse_strict_utc_secs(&env.expires_at_utc)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid_expires_at"))?;
    if approved_at_unix > now_unix.saturating_add(REMOTE_OP_FUTURE_SKEW_SECS) {
        return Err(Error::new(ErrorKind::Internal, "envelope_not_yet_valid"));
    }
    if now_unix >= expires_at_unix {
        return Err(Error::new(ErrorKind::Internal, "envelope_expired"));
    }

    // 4e. Strict Ed25519 verification against out-of-band pinned keys only
    let msg_bytes = msg.as_bytes();
    let verified = pinned_keys
        .iter()
        .any(|vk| vk.verify_strict(msg_bytes, &sig).is_ok());
    if !verified {
        return Err(Error::new(ErrorKind::Internal, "invalid_signature"));
    }

    let envelope_hash_sha256 = sha256_hex(msg_bytes);
    Ok(VerifiedRemoteOp {
        envelope: env,
        envelope_hash_sha256,
        approved_at_unix,
        expires_at_unix,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteOpStatus {
    Claimed,
    Verified,
    RolledBack,
    RollbackFailed,
    RejectedByAgent,
    PrecheckFailed,
    Failed,
}

impl RemoteOpStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Claimed => "claimed",
            Self::Verified => "verified",
            Self::RolledBack => "rolled_back",
            Self::RollbackFailed => "rollback_failed",
            Self::RejectedByAgent => "rejected_by_agent",
            Self::PrecheckFailed => "precheck_failed",
            Self::Failed => "failed",
        }
    }

    pub fn is_terminal(self) -> bool {
        !matches!(self, Self::Claimed)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteOpLocalRecord {
    pub operation_id: String,
    pub nonce_hex: String,
    pub envelope_hash_sha256: String,
    pub op_type: String,
    pub approved_at_utc: String,
    pub expires_at_utc: String,
    pub status: RemoteOpStatus,
    pub local_remediation_id: Option<u64>,
    pub target_targets_sha256: Option<String>,
    pub rollback_triggered: bool,
    pub reboot_required: bool,
    pub summary: String,
    pub updated_at_utc: String,
    pub report_synced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RemoteOpsState {
    pub schema_version: u32,
    pub pinned_tenant_id: Option<String>,
    pub records: Vec<RemoteOpLocalRecord>,
}

impl Default for RemoteOpsState {
    fn default() -> Self {
        Self {
            schema_version: REMOTE_OP_SCHEMA_VERSION,
            pinned_tenant_id: None,
            records: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemoteExecOutcome {
    pub status: RemoteOpStatus,
    pub local_remediation_id: Option<u64>,
    pub rollback_triggered: bool,
    pub reboot_required: bool,
    pub summary: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClaimOutcome {
    Claimed(RemoteOpLocalRecord),
    /// Exact `(operation_id, nonce_hex, envelope_hash_sha256)` already finished locally but report unsynced.
    PendingReportRetry(RemoteOpLocalRecord),
    Rejected(&'static str),
}

fn state_path(state_dir: &Path) -> PathBuf {
    state_dir.join(REMOTE_OP_STATE_FILE)
}

fn lock_path(state_dir: &Path) -> PathBuf {
    state_dir.join(REMOTE_OP_LOCK_FILE)
}

fn reject_if_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.file_type().is_symlink() => {
            Err(Error::new(ErrorKind::Internal, "refusing_symlink"))
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::new(
            ErrorKind::Internal,
            format!("lstat_failed: {e}"),
        )),
    }
}

fn verify_private_dir_mode(dir: &Path) -> Result<()> {
    reject_if_symlink(dir)?;
    let meta =
        fs::metadata(dir).map_err(|e| Error::new(ErrorKind::Internal, format!("stat_dir: {e}")))?;
    if !meta.is_dir() {
        return Err(Error::new(ErrorKind::Internal, "state_dir_not_directory"));
    }
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(Error::new(ErrorKind::Internal, "state_dir_permissive_mode"));
        }
    }
    Ok(())
}

fn ensure_private_state_dir(state_dir: &Path) -> Result<()> {
    reject_if_symlink(state_dir)?;
    if !state_dir.exists() {
        fs::create_dir_all(state_dir)
            .map_err(|e| Error::new(ErrorKind::Internal, format!("mkdir_state_dir: {e}")))?;
        #[cfg(unix)]
        fs::set_permissions(state_dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::new(ErrorKind::Internal, format!("chmod_state_dir: {e}")))?;
    }
    verify_private_dir_mode(state_dir)
}

fn open_no_follow_opt(path: &Path, write: bool, create: bool) -> Result<Option<File>> {
    reject_if_symlink(path)?;
    let mut opts = OpenOptions::new();
    opts.read(true);
    if write {
        opts.write(true);
    }
    if create {
        opts.create(true);
    }
    #[cfg(unix)]
    opts.mode(0o600);
    #[cfg(target_os = "linux")]
    opts.custom_flags(LINUX_O_NOFOLLOW);

    let file = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::new(
                ErrorKind::Internal,
                format!("open_remote_ops_file: {e}"),
            ))
        }
    };
    let meta = file
        .metadata()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("fstat_remote_ops_file: {e}")))?;
    if !meta.is_file() {
        return Err(Error::new(ErrorKind::Internal, "remote_ops_path_not_file"));
    }
    #[cfg(unix)]
    {
        let mode = meta.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return Err(Error::new(
                ErrorKind::Internal,
                "remote_ops_file_permissive_mode",
            ));
        }
    }
    Ok(Some(file))
}

fn open_no_follow(path: &Path, write: bool, create: bool) -> Result<File> {
    open_no_follow_opt(path, write, create)?
        .ok_or_else(|| Error::new(ErrorKind::Internal, "remote_ops_file_missing"))
}

fn acquire_lock(state_dir: &Path) -> Result<File> {
    ensure_private_state_dir(state_dir)?;
    let file = open_no_follow(&lock_path(state_dir), true, true)?;
    file.lock()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("lock_remote_ops_state: {e}")))?;
    Ok(file)
}

fn fsync_dir(dir: &Path) -> Result<()> {
    let f = File::open(dir)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("open_dir_for_fsync: {e}")))?;
    f.sync_all()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("fsync_state_dir: {e}")))
}

fn validate_state_invariants(state: &RemoteOpsState, serialized_len: usize) -> Result<()> {
    if serialized_len > MAX_REMOTE_OP_STATE_BYTES {
        return Err(Error::new(
            ErrorKind::Internal,
            "remote_ops_state_too_large",
        ));
    }
    if state.schema_version != REMOTE_OP_SCHEMA_VERSION {
        return Err(Error::new(
            ErrorKind::Internal,
            "remote_ops_state_bad_version",
        ));
    }
    if state.records.len() > MAX_REMOTE_OP_RECORDS {
        return Err(Error::new(
            ErrorKind::Internal,
            "remote_ops_state_record_cap_exceeded",
        ));
    }
    if let Some(ref tenant_id) = state.pinned_tenant_id {
        parse_strict_lowercase_uuid(tenant_id)
            .map_err(|_| Error::new(ErrorKind::Internal, "remote_ops_state_bad_tenant_pin"))?;
    } else if !state.records.is_empty() {
        return Err(Error::new(
            ErrorKind::Internal,
            "remote_ops_state_missing_tenant_pin",
        ));
    }
    let mut seen_ops = BTreeSet::new();
    let mut seen_nonces = BTreeSet::new();
    for r in &state.records {
        parse_strict_lowercase_uuid_v4(&r.operation_id)
            .map_err(|_| Error::new(ErrorKind::Internal, "remote_ops_state_bad_op_id"))?;
        parse_strict_lowercase_hex_16(&r.nonce_hex)
            .map_err(|_| Error::new(ErrorKind::Internal, "remote_ops_state_bad_nonce"))?;
        parse_strict_lowercase_hex_32(&r.envelope_hash_sha256)
            .map_err(|_| Error::new(ErrorKind::Internal, "remote_ops_state_bad_env_hash"))?;
        if !matches!(
            r.op_type.as_str(),
            "temporary_firewall_block"
                | "firewall_unblock"
                | "package_patch"
                | "package_patch_rollback"
        ) {
            return Err(Error::new(
                ErrorKind::Internal,
                "remote_ops_state_bad_op_type",
            ));
        }
        parse_strict_utc_secs(&r.approved_at_utc)
            .map_err(|_| Error::new(ErrorKind::Internal, "remote_ops_state_bad_approved_at"))?;
        parse_strict_utc_secs(&r.expires_at_utc)
            .map_err(|_| Error::new(ErrorKind::Internal, "remote_ops_state_bad_expires_at"))?;
        parse_strict_utc_secs(&r.updated_at_utc)
            .map_err(|_| Error::new(ErrorKind::Internal, "remote_ops_state_bad_updated_at"))?;
        if let Some(ref digest) = r.target_targets_sha256 {
            parse_strict_lowercase_hex_32(digest).map_err(|_| {
                Error::new(ErrorKind::Internal, "remote_ops_state_bad_targets_digest")
            })?;
        }
        if !is_safe_printable_text(&r.summary, 0, REMOTE_OP_MAX_SUMMARY_CHARS) {
            return Err(Error::new(
                ErrorKind::Internal,
                "remote_ops_state_bad_summary",
            ));
        }
        if !seen_ops.insert(r.operation_id.as_str()) {
            return Err(Error::new(
                ErrorKind::Internal,
                "remote_ops_state_duplicate_op_id",
            ));
        }
        if !seen_nonces.insert(r.nonce_hex.as_str()) {
            return Err(Error::new(
                ErrorKind::Internal,
                "remote_ops_state_duplicate_nonce",
            ));
        }
    }
    Ok(())
}

fn read_state_file(state_dir: &Path) -> Result<Option<RemoteOpsState>> {
    reject_if_symlink(state_dir)?;
    if !state_dir.exists() {
        return Ok(None);
    }
    verify_private_dir_mode(state_dir)?;
    let path = state_path(state_dir);
    reject_if_symlink(&path)?;
    let Some(mut file) = open_no_follow_opt(&path, false, false)? else {
        return Ok(None);
    };
    let meta = file
        .metadata()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("stat_remote_ops_state: {e}")))?;
    if meta.len() > MAX_REMOTE_OP_STATE_BYTES as u64 {
        return Err(Error::new(
            ErrorKind::Internal,
            "remote_ops_state_too_large",
        ));
    }
    let mut raw = Vec::new();
    let mut limited = (&mut file).take((MAX_REMOTE_OP_STATE_BYTES + 1) as u64);
    limited
        .read_to_end(&mut raw)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("read_remote_ops_state: {e}")))?;
    if raw.len() > MAX_REMOTE_OP_STATE_BYTES {
        return Err(Error::new(
            ErrorKind::Internal,
            "remote_ops_state_too_large",
        ));
    }
    let state: RemoteOpsState = serde_json::from_slice(&raw)
        .map_err(|_| Error::new(ErrorKind::Internal, "remote_ops_state_corrupt"))?;
    validate_state_invariants(&state, raw.len())?;
    Ok(Some(state))
}

fn write_state_atomic(state_dir: &Path, state: &RemoteOpsState) -> Result<()> {
    verify_private_dir_mode(state_dir)?;
    let bytes = serde_json::to_vec(state)
        .map_err(|_| Error::new(ErrorKind::Internal, "serialize_remote_ops_state"))?;
    validate_state_invariants(state, bytes.len())?;

    let target = state_path(state_dir);
    reject_if_symlink(&target)?;
    let tmp = state_dir.join(format!("{REMOTE_OP_STATE_FILE}.tmp.{}", std::process::id()));
    reject_if_symlink(&tmp)?;

    let mut opts = OpenOptions::new();
    opts.write(true).create(true).truncate(true);
    #[cfg(unix)]
    opts.mode(0o600);
    #[cfg(target_os = "linux")]
    opts.custom_flags(LINUX_O_NOFOLLOW);
    let mut f = opts.open(&tmp).map_err(|e| {
        Error::new(
            ErrorKind::Internal,
            format!("open_tmp_remote_ops_state: {e}"),
        )
    })?;
    if let Err(e) = f.write_all(&bytes) {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(Error::new(
            ErrorKind::Internal,
            format!("write_tmp_remote_ops_state: {e}"),
        ));
    }
    if let Err(e) = f.sync_all() {
        drop(f);
        let _ = fs::remove_file(&tmp);
        return Err(Error::new(
            ErrorKind::Internal,
            format!("fsync_tmp_remote_ops_state: {e}"),
        ));
    }
    drop(f);

    #[cfg(unix)]
    if let Err(e) = fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600)) {
        let _ = fs::remove_file(&tmp);
        return Err(Error::new(
            ErrorKind::Internal,
            format!("chmod_tmp_remote_ops_state: {e}"),
        ));
    }
    if let Err(e) = fs::rename(&tmp, &target) {
        let _ = fs::remove_file(&tmp);
        return Err(Error::new(
            ErrorKind::Internal,
            format!("rename_remote_ops_state: {e}"),
        ));
    }
    fsync_dir(state_dir)
}

/// Read-only helper for `policy.rs` reverse cross-store tenant pin check.
/// Returns `Ok(None)` ONLY when `remote-ops.state` does not exist; fails closed on any error.
pub(crate) fn read_pinned_tenant_id_readonly(state_dir: &Path) -> Result<Option<String>> {
    match read_state_file(state_dir)? {
        Some(s) => Ok(s.pinned_tenant_id),
        None => Ok(None),
    }
}

fn prune_state(state: &mut RemoteOpsState, now_unix: i64) {
    // Only synced records past expires + grace (600s) are eligible for eviction.
    state.records.retain(|r| {
        if !r.report_synced || !r.status.is_terminal() {
            return true;
        }
        let Ok(exp) = parse_strict_utc_secs(&r.expires_at_utc) else {
            return true;
        };
        now_unix < exp.saturating_add(REMOTE_OP_PRUNE_AGE_SECS)
    });

    while state.records.len() >= MAX_REMOTE_OP_RECORDS {
        let evict_idx = state
            .records
            .iter()
            .position(|r| {
                r.report_synced
                    && r.status.is_terminal()
                    && r.op_type != "package_patch"
                    && parse_strict_utc_secs(&r.expires_at_utc).is_ok_and(|exp| {
                        now_unix >= exp.saturating_add(REMOTE_OP_REPLAY_GRACE_SECS)
                    })
            })
            .or_else(|| {
                state.records.iter().position(|r| {
                    r.report_synced
                        && r.status.is_terminal()
                        && parse_strict_utc_secs(&r.expires_at_utc).is_ok_and(|exp| {
                            now_unix >= exp.saturating_add(REMOTE_OP_REPLAY_GRACE_SECS)
                        })
                })
            });
        match evict_idx {
            Some(i) => {
                state.records.remove(i);
            }
            None => break,
        }
    }
}

/// Startup crash recovery: transition pre-existing `claimed` records to `failed` (never re-execute).
pub fn recover_interrupted_claims(
    state_dir: &Path,
    now_unix: i64,
) -> Result<Vec<RemoteOpLocalRecord>> {
    let _lock = acquire_lock(state_dir)?;
    let Some(mut state) = read_state_file(state_dir)? else {
        return Ok(Vec::new());
    };
    let ts = format_rfc3339_utc(now_unix)
        .map_err(|_| Error::new(ErrorKind::Internal, "format_utc_failed"))?;
    let mut recovered = Vec::new();
    for r in &mut state.records {
        if r.status == RemoteOpStatus::Claimed {
            r.status = RemoteOpStatus::Failed;
            r.report_synced = false;
            r.summary = "interrupted after claim; manual check required".to_string();
            r.updated_at_utc = ts.clone();
            recovered.push(r.clone());
        }
    }
    if !recovered.is_empty() {
        write_state_atomic(state_dir, &state)?;
    }
    Ok(recovered)
}

/// Steps 5–8: Lock, symmetric cross-store tenant pin, anti-replay/equivocation, anti-eviction,
/// and atomic write-ahead `status = claimed` persistence. Lock is released on return.
pub fn claim_verified_remote_op(
    state_dir: &Path,
    verified: &VerifiedRemoteOp,
    now_unix: i64,
) -> Result<ClaimOutcome> {
    let _lock = acquire_lock(state_dir)?;
    let mut state = read_state_file(state_dir)?.unwrap_or_default();

    // Honor lock hierarchy: remote-ops.state.lock -> policy.state.lock (fail-closed on Err).
    if let Some(policy_tenant) = read_policy_pinned_tenant_id(state_dir)? {
        if verified.envelope.tenant_id != policy_tenant {
            return Ok(ClaimOutcome::Rejected("tenant_pin_mismatch"));
        }
    }
    if let Some(ref pinned_tenant) = state.pinned_tenant_id {
        if &verified.envelope.tenant_id != pinned_tenant {
            return Ok(ClaimOutcome::Rejected("tenant_pin_mismatch"));
        }
    }

    // Anti-replay and anti-equivocation on operation_id OR nonce_hex.
    for existing in &state.records {
        let same_op = existing.operation_id == verified.envelope.operation_id;
        let same_nonce = existing.nonce_hex == verified.envelope.nonce_hex;
        if same_op || same_nonce {
            if same_op
                && same_nonce
                && existing.envelope_hash_sha256 == verified.envelope_hash_sha256
                && !existing.report_synced
                && existing.status.is_terminal()
            {
                return Ok(ClaimOutcome::PendingReportRetry(existing.clone()));
            }
            if same_op != same_nonce
                || existing.envelope_hash_sha256 != verified.envelope_hash_sha256
            {
                return Ok(ClaimOutcome::Rejected("operation_equivocation_rejected"));
            }
            return Ok(ClaimOutcome::Rejected("operation_replay_rejected"));
        }
    }

    prune_state(&mut state, now_unix);
    if state.records.len() >= MAX_REMOTE_OP_RECORDS {
        return Ok(ClaimOutcome::Rejected("remote_ops_state_full"));
    }

    let target_targets_sha256 = match &verified.envelope.payload {
        RemoteOpPayloadV1::PackagePatch { targets, .. } => Some(canonical_targets_sha256(targets)?),
        _ => None,
    };

    let ts = format_rfc3339_utc(now_unix)
        .map_err(|_| Error::new(ErrorKind::Internal, "format_utc_failed"))?;
    let record = RemoteOpLocalRecord {
        operation_id: verified.envelope.operation_id.clone(),
        nonce_hex: verified.envelope.nonce_hex.clone(),
        envelope_hash_sha256: verified.envelope_hash_sha256.clone(),
        op_type: verified.envelope.payload.op_type_str().to_string(),
        approved_at_utc: verified.envelope.approved_at_utc.clone(),
        expires_at_utc: verified.envelope.expires_at_utc.clone(),
        status: RemoteOpStatus::Claimed,
        local_remediation_id: None,
        target_targets_sha256,
        rollback_triggered: false,
        reboot_required: false,
        summary: "claimed".to_string(),
        updated_at_utc: ts,
        report_synced: false,
    };

    state.pinned_tenant_id = Some(verified.envelope.tenant_id.clone());
    state.records.push(record.clone());
    write_state_atomic(state_dir, &state)?;
    Ok(ClaimOutcome::Claimed(record))
}

/// Look up a prior local `package_patch` record for `package_patch_rollback` anti-aliasing.
pub fn lookup_rollback_target(
    state_dir: &Path,
    target_operation_id: &str,
) -> Result<Option<(u64, String)>> {
    let _lock = acquire_lock(state_dir)?;
    let Some(state) = read_state_file(state_dir)? else {
        return Ok(None);
    };
    let rec = state.records.iter().find(|r| {
        r.operation_id == target_operation_id
            && r.op_type == "package_patch"
            && matches!(r.status, RemoteOpStatus::Verified | RemoteOpStatus::Failed)
    });
    match rec {
        Some(r) => match (r.local_remediation_id, r.target_targets_sha256.clone()) {
            (Some(id), Some(digest)) => Ok(Some((id, digest))),
            _ => Ok(None),
        },
        None => Ok(None),
    }
}

/// Transition a claimed record to its terminal outcome and persist atomically.
pub fn complete_claimed_remote_op(
    state_dir: &Path,
    operation_id: &str,
    outcome: &RemoteExecOutcome,
    now_unix: i64,
) -> Result<RemoteOpLocalRecord> {
    let _lock = acquire_lock(state_dir)?;
    let mut state = read_state_file(state_dir)?
        .ok_or_else(|| Error::new(ErrorKind::Internal, "remote_ops_state_missing"))?;
    let ts = format_rfc3339_utc(now_unix)
        .map_err(|_| Error::new(ErrorKind::Internal, "format_utc_failed"))?;
    let rec = state
        .records
        .iter_mut()
        .find(|r| r.operation_id == operation_id)
        .ok_or_else(|| Error::new(ErrorKind::Internal, "remote_op_not_found"))?;
    if rec.status != RemoteOpStatus::Claimed {
        return Err(Error::new(
            ErrorKind::Internal,
            "remote_op_already_terminal",
        ));
    }
    rec.status = outcome.status;
    rec.local_remediation_id = outcome.local_remediation_id;
    rec.rollback_triggered = outcome.rollback_triggered;
    rec.reboot_required = outcome.reboot_required;
    rec.summary = sanitize_remote_summary(&outcome.summary);
    rec.updated_at_utc = ts;
    rec.report_synced = false;
    let updated = rec.clone();
    write_state_atomic(state_dir, &state)?;
    Ok(updated)
}

/// Snapshot up to `max_count` unsynced terminal records; releases lock before HTTP I/O.
pub fn snapshot_unsynced_reports(
    state_dir: &Path,
    max_count: usize,
) -> Result<Vec<RemoteOpLocalRecord>> {
    snapshot_unsynced_reports_after(state_dir, max_count, None)
}

/// Round-robin variant starting strictly after `after_operation_id` and wrapping around,
/// preventing persistent non-200/409 records from starving newer unsynced reports.
pub fn snapshot_unsynced_reports_after(
    state_dir: &Path,
    max_count: usize,
    after_operation_id: Option<&str>,
) -> Result<Vec<RemoteOpLocalRecord>> {
    reject_if_symlink(state_dir)?;
    if !state_dir.exists() {
        return Ok(Vec::new());
    }
    let _lock = acquire_lock(state_dir)?;
    let Some(state) = read_state_file(state_dir)? else {
        return Ok(Vec::new());
    };
    let pending: Vec<RemoteOpLocalRecord> = state
        .records
        .into_iter()
        .filter(|r| !r.report_synced && r.status.is_terminal())
        .collect();
    if pending.is_empty() || max_count == 0 {
        return Ok(Vec::new());
    }
    let start = after_operation_id
        .and_then(|last| pending.iter().position(|r| r.operation_id == last))
        .map_or(0, |idx| (idx + 1) % pending.len());
    let take_n = max_count.min(pending.len());
    let mut out = Vec::with_capacity(take_n);
    for offset in 0..take_n {
        out.push(pending[(start + offset) % pending.len()].clone());
    }
    Ok(out)
}

/// Mark a local record's cloud report as synced after HTTP `200` or `409`.
pub fn mark_report_synced(state_dir: &Path, operation_id: &str) -> Result<()> {
    let _lock = acquire_lock(state_dir)?;
    let Some(mut state) = read_state_file(state_dir)? else {
        return Ok(());
    };
    if let Some(rec) = state
        .records
        .iter_mut()
        .find(|r| r.operation_id == operation_id)
    {
        rec.report_synced = true;
        write_state_atomic(state_dir, &state)?;
    }
    Ok(())
}

/// Load offline remote-ops state under `remote-ops.state.lock` (`retris-cli cloud remote-ops-status`).
/// Does not create `state_dir` or lockfiles when the directory or state file does not exist.
pub fn load_remote_ops_state(state_dir: &Path) -> Result<RemoteOpsState> {
    reject_if_symlink(state_dir)?;
    if !state_dir.exists() {
        return Ok(RemoteOpsState::default());
    }
    verify_private_dir_mode(state_dir)?;
    let path = state_path(state_dir);
    reject_if_symlink(&path)?;
    if !path.exists() {
        return Ok(RemoteOpsState::default());
    }
    let _lock = acquire_lock(state_dir)?;
    Ok(read_state_file(state_dir)?.unwrap_or_default())
}

pub fn render_remote_ops_status_text(state: &RemoteOpsState) -> String {
    let mut out = String::new();
    out.push_str(&format!(
        "schema_version: {}\npinned_tenant_id: {}\nrecord_count: {}\n",
        state.schema_version,
        state.pinned_tenant_id.as_deref().unwrap_or("none"),
        state.records.len()
    ));
    for r in state.records.iter().rev().take(20) {
        out.push_str(&format!(
            "- {} {} status={} synced={} remed_id={} summary={}\n",
            r.operation_id,
            r.op_type,
            r.status.as_str(),
            r.report_synced,
            r.local_remediation_id
                .map_or_else(|| "none".to_string(), |id| id.to_string()),
            r.summary
        ));
    }
    out
}

pub fn render_remote_ops_status_json(state: &RemoteOpsState) -> String {
    let records: Vec<serde_json::Value> = state
        .records
        .iter()
        .map(|r| {
            serde_json::json!({
                "operation_id": r.operation_id,
                "op_type": r.op_type,
                "status": r.status.as_str(),
                "approved_at_utc": r.approved_at_utc,
                "expires_at_utc": r.expires_at_utc,
                "local_remediation_id": r.local_remediation_id,
                "rollback_triggered": r.rollback_triggered,
                "reboot_required": r.reboot_required,
                "report_synced": r.report_synced,
                "summary": r.summary,
                "updated_at_utc": r.updated_at_utc,
            })
        })
        .collect();
    serde_json::json!({
        "schema_version": state.schema_version,
        "pinned_tenant_id": state.pinned_tenant_id,
        "record_count": state.records.len(),
        "records": records,
    })
    .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud::policy::{
        apply_verified_policy, build_policy_signing_message, PolicyPayloadV1, SignedPolicyBundleV1,
    };
    use ed25519_dalek::{Signer, SigningKey};

    // Exact shared deterministic Ed25519 keypair (distinct from TASK-039 seed 01..20).
    // Matches retris-cloud/packages/contracts/test/remote-ops.test.ts.
    const GOLDEN_SEED: [u8; 32] = [
        0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
        0xb0, 0xb1, 0xb2, 0xb3, 0xb4, 0xb5, 0xb6, 0xb7, 0xb8, 0xb9, 0xba, 0xbb, 0xbc, 0xbd, 0xbe,
        0xbf, 0xc0,
    ];
    const GOLDEN_PUB_HEX: &str = "0b47823e71095dd59be78ac271c576ef389f87b64561ab07cf9a4ebcd02d2041";
    const TENANT_A: &str = "22222222-2222-4222-8222-222222222222";
    const TENANT_B: &str = "55555555-5555-4555-8555-555555555555";
    const HOST_ID: &str = "44444444-4444-4444-8444-444444444444";
    const KEY_ID: &str = "remote-op-golden-key-1";
    const APPROVED_AT: &str = "2026-12-22T12:00:00Z";
    const EXPIRES_AT: &str = "2026-12-22T12:15:00Z";
    const NOW: i64 = 1_797_940_800; // 2026-12-22T12:00:00Z

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("retris-ro-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        #[cfg(unix)]
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        p
    }

    fn sign_env(
        sk: &SigningKey,
        op_id: &str,
        tenant: &str,
        host: &str,
        nonce: &str,
        payload: RemoteOpPayloadV1,
        exp: &str,
    ) -> Vec<u8> {
        let mut env = SignedRemoteOpV1 {
            schema_version: 1,
            operation_id: op_id.to_string(),
            tenant_id: tenant.to_string(),
            target_host_id: host.to_string(),
            nonce_hex: nonce.to_string(),
            key_id: KEY_ID.to_string(),
            approved_at_utc: APPROVED_AT.to_string(),
            expires_at_utc: exp.to_string(),
            payload,
            signature_ed25519_hex: String::new(),
        };
        let msg = build_remote_op_signing_message(&env).expect("msg");
        let sig = sk.sign(msg.as_bytes());
        env.signature_ed25519_hex = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        serde_json::to_vec(&env).expect("json")
    }

    #[test]
    fn matches_all_four_shared_golden_vectors() {
        let sk = SigningKey::from_bytes(&GOLDEN_SEED);
        let pub_hex: String = sk
            .verifying_key()
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(pub_hex, GOLDEN_PUB_HEX);
        let pinned =
            validate_remote_op_signing_public_keys(&[GOLDEN_PUB_HEX.to_string()]).expect("keys");

        let cases = [
            (
                "10000000-0000-4000-8000-000000000001",
                "00112233445566778899aabbccddeef1",
                RemoteOpPayloadV1::TemporaryFirewallBlock {
                    source: "203.0.113.10".into(),
                    protocol: "tcp".into(),
                    port: 22,
                    duration_secs: 600,
                },
                r#"{"duration_secs":600,"op_type":"temporary_firewall_block","port":22,"protocol":"tcp","source":"203.0.113.10"}"#,
                "3b002eeca6c8c37fe97de0f8ca9751e0970db8265f4269625677323d38f2dbc5",
                "4903acce2bc8ed6f5f4cfae427d7c233ce88e45dfbf85e4a83176b9a49020d8f",
                "ecc9a46c77a20865ebf10630af358a691326173d9f5688ae103d29b09a298cc144a579d2ea8ff779a10bf3d3774b20085e6a58986157f19d7d2f82fe5727c806",
            ),
            (
                "10000000-0000-4000-8000-000000000002",
                "00112233445566778899aabbccddeef2",
                RemoteOpPayloadV1::FirewallUnblock {
                    source: "203.0.113.10".into(),
                    protocol: "tcp".into(),
                    port: 22,
                },
                r#"{"op_type":"firewall_unblock","port":22,"protocol":"tcp","source":"203.0.113.10"}"#,
                "7b8f08c345ef21bf437a86d80b56e5d3e3601a22cce6010018ddad0835b525e3",
                "d041f1880f39829a2387eba802b4419d74d48971f616ba4973bd53dbd984e61d",
                "f306805e6521f05070fbe5b024463bded13c21181eaeb7c3ada2de7ba44c30f54abc0e9a32523f49d5adac206baf1212735a460b5208205902a7898d62ca0a0d",
            ),
            (
                "10000000-0000-4000-8000-000000000003",
                "00112233445566778899aabbccddeef3",
                RemoteOpPayloadV1::PackagePatch {
                    targets: vec![
                        RemotePatchTarget { name: "zlib".into(), fixed_evr: "1.3.1-2.fc44".into() },
                        RemotePatchTarget { name: "OpenSSL".into(), fixed_evr: "1:3.2.2-1.fc44".into() },
                        RemotePatchTarget { name: "curl".into(), fixed_evr: "8.9.1-1.fc44".into() },
                    ],
                    exposure_correlated: true,
                },
                r#"{"exposure_correlated":true,"op_type":"package_patch","targets":[{"fixed_evr":"1:3.2.2-1.fc44","name":"OpenSSL"},{"fixed_evr":"8.9.1-1.fc44","name":"curl"},{"fixed_evr":"1.3.1-2.fc44","name":"zlib"}]}"#,
                "7fe9885014414d29e7a1233c3efffbeae0e49e3e56b0803e91cf8f3227e381ff",
                "397ae1866801777934e6946dbd92d74592a50c5c522138bb7c537ee0cd7e1646",
                "a59cfab0496aee4291ea2a25b06e664edaf3bc1e31476c791736587ce567ee3864158ac3718356b0692291c7812a0d015f48a47a33d851c998f46480365fdb00",
            ),
            (
                "10000000-0000-4000-8000-000000000004",
                "00112233445566778899aabbccddeef4",
                RemoteOpPayloadV1::PackagePatchRollback {
                    target_operation_id: "33333333-3333-4333-8333-333333333333".into(),
                },
                r#"{"op_type":"package_patch_rollback","target_operation_id":"33333333-3333-4333-8333-333333333333"}"#,
                "671acc99423109f8adca26204ebe38d24f1f79c968da463af284fa6d2f37b5d6",
                "6c6ae955aa5ae56285fa066845ccc67ae4a578ebee3dd3fd92c0929a4f6f2c35",
                "65134bb6ccc41d513d3541c0fb5be2acf792f5306b0fc3cc5947d8a1b6a90a91fe7473d924508751fbe717fc8dc05146837e3d18d667d1fa77ed5453cbd47803",
            ),
        ];

        for (op_id, nonce, payload, want_json, want_psha, want_ehash, want_sig) in cases {
            assert_eq!(payload.canonical_json().unwrap(), want_json);
            assert_eq!(payload.payload_sha256().unwrap(), want_psha);
            let env = SignedRemoteOpV1 {
                schema_version: 1,
                operation_id: op_id.into(),
                tenant_id: TENANT_A.into(),
                target_host_id: HOST_ID.into(),
                nonce_hex: nonce.into(),
                key_id: KEY_ID.into(),
                approved_at_utc: APPROVED_AT.into(),
                expires_at_utc: EXPIRES_AT.into(),
                payload,
                signature_ed25519_hex: want_sig.into(),
            };
            assert_eq!(
                compute_remote_op_envelope_hash_sha256(&env).unwrap(),
                want_ehash
            );
            let raw = serde_json::to_vec(&env).unwrap();
            let v = verify_remote_op_envelope(&raw, HOST_ID, &pinned, NOW).expect("verify ok");
            assert_eq!(v.envelope_hash_sha256, want_ehash);
        }
    }

    #[test]
    fn rejects_tampered_domain_host_clock_evr_ipv4_and_forbidden_fields() {
        let sk = SigningKey::from_bytes(&GOLDEN_SEED);
        let pinned = validate_remote_op_signing_public_keys(&[GOLDEN_PUB_HEX.to_string()]).unwrap();
        let payload = RemoteOpPayloadV1::FirewallUnblock {
            source: "203.0.113.10".into(),
            protocol: "tcp".into(),
            port: 22,
        };
        let raw = sign_env(
            &sk,
            "10000000-0000-4000-8000-000000000010",
            TENANT_A,
            HOST_ID,
            "00112233445566778899aabbccddee10",
            payload.clone(),
            EXPIRES_AT,
        );
        assert!(verify_remote_op_envelope(
            &raw,
            "99999999-9999-4999-8999-999999999999",
            &pinned,
            NOW
        )
        .is_err());
        assert!(verify_remote_op_envelope(&raw, HOST_ID, &pinned, NOW + 900).is_err()); // expired
        assert!(verify_remote_op_envelope(&raw, HOST_ID, &pinned, NOW - 301).is_err()); // future skew

        // Wrong key (T2 policy key) must fail
        let t2_sk = SigningKey::from_bytes(&[0x01; 32]);
        let wrong_key_raw = sign_env(
            &t2_sk,
            "10000000-0000-4000-8000-000000000011",
            TENANT_A,
            HOST_ID,
            "00112233445566778899aabbccddee11",
            payload,
            EXPIRES_AT,
        );
        assert!(verify_remote_op_envelope(&wrong_key_raw, HOST_ID, &pinned, NOW).is_err());

        // TTL > 3600s rejected by both signing message builder and envelope verifier.
        let mut long_env = SignedRemoteOpV1 {
            schema_version: 1,
            operation_id: "10000000-0000-4000-8000-000000000012".into(),
            tenant_id: TENANT_A.into(),
            target_host_id: HOST_ID.into(),
            nonce_hex: "00112233445566778899aabbccddee12".into(),
            key_id: KEY_ID.into(),
            approved_at_utc: APPROVED_AT.into(),
            expires_at_utc: "2026-12-22T13:00:01Z".into(),
            payload: RemoteOpPayloadV1::FirewallUnblock {
                source: "203.0.113.10".into(),
                protocol: "tcp".into(),
                port: 22,
            },
            signature_ed25519_hex: String::new(),
        };
        assert!(build_remote_op_signing_message(&long_env).is_err());
        let raw_msg = format!(
            "RETRIS-REMOTE-OP-V1\nschema_version=1\noperation_id={}\ntenant_id={TENANT_A}\ntarget_host_id={HOST_ID}\nnonce_hex={}\nkey_id={KEY_ID}\napproved_at_utc={APPROVED_AT}\nexpires_at_utc=2026-12-22T13:00:01Z\npayload_sha256={}\n",
            long_env.operation_id,
            long_env.nonce_hex,
            long_env.payload.payload_sha256().unwrap()
        );
        long_env.signature_ed25519_hex = sk
            .sign(raw_msg.as_bytes())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let long_ttl = serde_json::to_vec(&long_env).unwrap();
        assert!(verify_remote_op_envelope(&long_ttl, HOST_ID, &pinned, NOW).is_err());

        // Strict EVR & reserved IPv4 & forbidden field
        assert!(!is_valid_strict_evr("+1:1.0-1"));
        assert!(!is_valid_strict_evr("01:1.0-1"));
        assert!(is_valid_strict_evr("1:3.2.2-1.fc44"));
        assert!(is_reserved_block_ipv4(Ipv4Addr::new(127, 0, 0, 1)));
        assert!(parse_canonical_ipv4("01.2.3.4").is_err());
        let bad_json = br#"{"op_type":"firewall_unblock","source":"203.0.113.10","protocol":"tcp","port":22,"shell":"id"}"#;
        assert!(serde_json::from_slice::<RemoteOpPayloadV1>(bad_json).is_err());
    }

    #[test]
    fn claim_replay_equivocation_crash_recovery_eviction_and_cross_store_pin() {
        let dir = temp_dir("lifecycle");
        let sk = SigningKey::from_bytes(&GOLDEN_SEED);
        let pinned = validate_remote_op_signing_public_keys(&[GOLDEN_PUB_HEX.to_string()]).unwrap();
        let raw1 = sign_env(
            &sk,
            "10000000-0000-4000-8000-000000000021",
            TENANT_A,
            HOST_ID,
            "00112233445566778899aabbccddee21",
            RemoteOpPayloadV1::FirewallUnblock {
                source: "203.0.113.10".into(),
                protocol: "tcp".into(),
                port: 22,
            },
            EXPIRES_AT,
        );
        let v1 = verify_remote_op_envelope(&raw1, HOST_ID, &pinned, NOW).unwrap();
        assert!(matches!(
            claim_verified_remote_op(&dir, &v1, NOW).unwrap(),
            ClaimOutcome::Claimed(_)
        ));

        // Duplicate while claimed -> replay rejected
        assert!(matches!(
            claim_verified_remote_op(&dir, &v1, NOW).unwrap(),
            ClaimOutcome::Rejected("operation_replay_rejected")
        ));

        // Crash recovery transitions claimed -> failed without re-executing
        let recovered = recover_interrupted_claims(&dir, NOW + 5).unwrap();
        assert_eq!(recovered.len(), 1);
        assert_eq!(recovered[0].status, RemoteOpStatus::Failed);
        assert!(!recovered[0].report_synced);

        // Exact retry before synced yields PendingReportRetry
        assert!(matches!(
            claim_verified_remote_op(&dir, &v1, NOW + 6).unwrap(),
            ClaimOutcome::PendingReportRetry(_)
        ));

        // Equivocation (same op_id & nonce, different payload) rejected
        let raw_eq = sign_env(
            &sk,
            "10000000-0000-4000-8000-000000000021",
            TENANT_A,
            HOST_ID,
            "00112233445566778899aabbccddee21",
            RemoteOpPayloadV1::FirewallUnblock {
                source: "198.51.100.9".into(),
                protocol: "tcp".into(),
                port: 22,
            },
            EXPIRES_AT,
        );
        let v_eq = verify_remote_op_envelope(&raw_eq, HOST_ID, &pinned, NOW).unwrap();
        assert!(matches!(
            claim_verified_remote_op(&dir, &v_eq, NOW + 7).unwrap(),
            ClaimOutcome::Rejected("operation_equivocation_rejected")
        ));

        // Reverse cross-store pin: T2 policy for TENANT_B rejected when remote-ops pinned TENANT_A
        let t2_sk = SigningKey::from_bytes(&[0x01; 32]);
        let t2_keys = vec![t2_sk.verifying_key()];
        let mut pol = SignedPolicyBundleV1 {
            schema_version: 1,
            policy_id: "66666666-6666-4666-8666-666666666666".into(),
            tenant_id: TENANT_B.into(),
            target_host_id: Some(HOST_ID.into()),
            revision: 1,
            key_id: "t2-k1".into(),
            issued_at_utc: APPROVED_AT.into(),
            expires_at_utc: "2026-12-29T12:00:00Z".into(),
            payload: PolicyPayloadV1 {
                scan_interval_secs: Some(60),
                cloud_sync_interval_secs: None,
                cloud_sync_timeout_secs: None,
            },
            signature_ed25519_hex: String::new(),
        };
        let pmsg = build_policy_signing_message(&pol).unwrap();
        pol.signature_ed25519_hex = t2_sk
            .sign(pmsg.as_bytes())
            .to_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let pol_raw = serde_json::to_vec(&pol).unwrap();
        assert!(apply_verified_policy(&dir, &pol_raw, HOST_ID, &t2_keys, NOW).is_err());

        // Forward cross-store pin: corrupt policy.state fails closed
        fs::write(dir.join("policy.state"), b"{not json").unwrap();
        #[cfg(unix)]
        fs::set_permissions(dir.join("policy.state"), fs::Permissions::from_mode(0o600)).unwrap();
        let raw2 = sign_env(
            &sk,
            "10000000-0000-4000-8000-000000000022",
            TENANT_A,
            HOST_ID,
            "00112233445566778899aabbccddee22",
            RemoteOpPayloadV1::FirewallUnblock {
                source: "203.0.113.10".into(),
                protocol: "tcp".into(),
                port: 22,
            },
            EXPIRES_AT,
        );
        let v2 = verify_remote_op_envelope(&raw2, HOST_ID, &pinned, NOW).unwrap();
        assert!(claim_verified_remote_op(&dir, &v2, NOW + 8).is_err());
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn five_hundred_worst_case_utf8_records_fit_under_1mib_and_anti_eviction_holds() {
        let dir = temp_dir("cap500");
        let mut records = Vec::with_capacity(MAX_REMOTE_OP_RECORDS);
        // Worst-case JSON escaping: '"' expands to '\"' (2 bytes per char; 256 quotes = 512 bytes)
        let worst_summary = "\"".repeat(REMOTE_OP_MAX_SUMMARY_CHARS);
        for i in 0..MAX_REMOTE_OP_RECORDS {
            records.push(RemoteOpLocalRecord {
                operation_id: format!("10000000-0000-4000-8000-{i:012}"),
                nonce_hex: format!("{i:032x}"),
                envelope_hash_sha256: "a".repeat(64),
                op_type: "package_patch".into(),
                approved_at_utc: APPROVED_AT.into(),
                expires_at_utc: EXPIRES_AT.into(),
                status: RemoteOpStatus::Verified,
                local_remediation_id: Some(i as u64 + 1),
                target_targets_sha256: Some("b".repeat(64)),
                rollback_triggered: false,
                reboot_required: false,
                summary: worst_summary.clone(),
                updated_at_utc: APPROVED_AT.into(),
                report_synced: false, // unsynced -> anti-eviction must refuse eviction
            });
        }
        let state = RemoteOpsState {
            schema_version: 1,
            pinned_tenant_id: Some(TENANT_A.into()),
            records,
        };
        let bytes = serde_json::to_vec(&state).unwrap();
        assert!(
            bytes.len() < MAX_REMOTE_OP_STATE_BYTES,
            "bytes={}",
            bytes.len()
        );
        write_state_atomic(&dir, &state).expect("write 500 records under 1 MiB");

        let sk = SigningKey::from_bytes(&GOLDEN_SEED);
        let pinned = validate_remote_op_signing_public_keys(&[GOLDEN_PUB_HEX.to_string()]).unwrap();
        let raw_extra = sign_env(
            &sk,
            "10000000-0000-4000-8000-000000000999",
            TENANT_A,
            HOST_ID,
            "ffffffffffffffffffffffffffffffff",
            RemoteOpPayloadV1::FirewallUnblock {
                source: "203.0.113.10".into(),
                protocol: "tcp".into(),
                port: 22,
            },
            EXPIRES_AT,
        );
        let v_extra = verify_remote_op_envelope(&raw_extra, HOST_ID, &pinned, NOW).unwrap();
        assert_eq!(
            claim_verified_remote_op(&dir, &v_extra, NOW).unwrap(),
            ClaimOutcome::Rejected("remote_ops_state_full")
        );

        #[cfg(unix)]
        {
            let _ = fs::remove_file(state_path(&dir));
            std::os::unix::fs::symlink("/etc/passwd", state_path(&dir)).unwrap();
            assert!(load_remote_ops_state(&dir).is_err());
        }
        let _ = fs::remove_dir_all(&dir);
    }
}
