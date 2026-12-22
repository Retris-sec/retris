//! Pull-only Ed25519 signed T2 fleet policy verification and Class A storage (TASK-039).
//!
//! Security boundaries:
//! - Asymmetric Ed25519 (`verify_strict()`) strictly separated from HMAC-SHA256 ingest secrets.
//! - Out-of-band pinned lowercase 64-char hex public keys (`1..=4`).
//! - Strict T2 allowlist (`PolicyPayloadV1`, 3 live wired tuning fields only).
//! - Dedicated strict lowercase UUID/UUIDv4, 20-char UTC (no fractional seconds), and hex validators.
//! - Class A (`0700` dir verified on load & write, `0600` files, symlink-safe, `sync_all` + parent dir `sync_all`).
//! - Exclusive advisory lock via safe `std::fs::File::lock()` (no `unsafe`, no `libc`).

use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::vuln::advisory::parse_rfc3339_utc;
use crate::vuln::sha256::sha256_hex;
use crate::vuln::sync::format_rfc3339_utc;
use crate::{Error, ErrorKind, Result};

pub const POLICY_SCHEMA_VERSION: u32 = 1;
pub const MAX_POLICY_BUNDLE_BYTES: usize = 16_384;
pub const MAX_POLICY_SIGNING_KEYS: usize = 4;
pub const POLICY_TTL_MAX_SECS: i64 = 2_592_000; // 30 days
pub const POLICY_FUTURE_SKEW_SECS: i64 = 300; // 5 minutes

const POLICY_STATE_FILE: &str = "policy.state";
const POLICY_PREV_FILE: &str = "policy.prev.state";
const POLICY_LOCK_FILE: &str = "policy.state.lock";

/// Strictly allowlisted T2 runtime tuning payload (3 live wired fields only).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyPayloadV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scan_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_sync_interval_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cloud_sync_timeout_secs: Option<u64>,
}

impl PolicyPayloadV1 {
    pub fn validate(&self) -> Result<()> {
        if self.scan_interval_secs.is_none()
            && self.cloud_sync_interval_secs.is_none()
            && self.cloud_sync_timeout_secs.is_none()
        {
            return Err(Error::usage(
                "policy payload must specify at least one field",
            ));
        }
        if let Some(v) = self.scan_interval_secs {
            if !(10..=3600).contains(&v) {
                return Err(Error::usage("scan_interval_secs out of range"));
            }
        }
        if let Some(v) = self.cloud_sync_interval_secs {
            if !(60..=3600).contains(&v) {
                return Err(Error::usage("cloud_sync_interval_secs out of range"));
            }
        }
        if let Some(v) = self.cloud_sync_timeout_secs {
            if !(1..=60).contains(&v) {
                return Err(Error::usage("cloud_sync_timeout_secs out of range"));
            }
        }
        Ok(())
    }
}

/// Strictly validated Ed25519-signed policy bundle envelope.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedPolicyBundleV1 {
    pub schema_version: u32,
    pub policy_id: String,
    pub tenant_id: String,
    pub target_host_id: Option<String>,
    pub revision: u64,
    pub key_id: String,
    pub issued_at_utc: String,
    pub expires_at_utc: String,
    pub payload: PolicyPayloadV1,
    pub signature_ed25519_hex: String,
}

/// Persisted Class A policy anti-replay & active state (`policy.state`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyState {
    pub schema_version: u32,
    pub pinned_tenant_id: Option<String>,
    pub active_revision: u64,
    pub min_accepted_revision: u64,
    pub active_bundle_hash: Option<String>,
    pub policy_id: Option<String>,
    pub target_host_id: Option<String>,
    pub key_id: Option<String>,
    pub issued_at_utc: Option<String>,
    pub expires_at_utc: Option<String>,
    pub applied_at_utc: Option<String>,
    pub payload: Option<PolicyPayloadV1>,
}

impl Default for PolicyState {
    fn default() -> Self {
        Self {
            schema_version: POLICY_SCHEMA_VERSION,
            pinned_tenant_id: None,
            active_revision: 0,
            min_accepted_revision: 0,
            active_bundle_hash: None,
            policy_id: None,
            target_host_id: None,
            key_id: None,
            issued_at_utc: None,
            expires_at_utc: None,
            applied_at_utc: None,
            payload: None,
        }
    }
}

/// Effective runtime policy state loaded per daemon tick.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EffectivePolicy {
    /// No active policy applied (or cleared via rollback).
    Inactive { state: PolicyState },
    /// Active unexpired policy to apply in memory.
    Active {
        state: PolicyState,
        payload: PolicyPayloadV1,
    },
    /// Active policy exists on disk for anti-replay, but has expired -> revert in-memory to defaults.
    Expired { state: PolicyState },
}

/// Outcome of `apply_verified_policy`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyApplyOutcome {
    Applied {
        revision: u64,
        policy_id: String,
        payload: PolicyPayloadV1,
    },
    Unchanged {
        revision: u64,
    },
}

/// Strict lowercase canonical UUID validator (`8-4-4-4-12`, no silent lowercasing).
pub fn parse_strict_lowercase_uuid(s: &str) -> Result<&str> {
    let b = s.as_bytes();
    if b.len() != 36 {
        return Err(Error::usage("invalid uuid length"));
    }
    for (i, &ch) in b.iter().enumerate() {
        if i == 8 || i == 13 || i == 18 || i == 23 {
            if ch != b'-' {
                return Err(Error::usage("invalid uuid separator"));
            }
        } else if !(ch.is_ascii_digit() || (b'a'..=b'f').contains(&ch)) {
            return Err(Error::usage("uuid must be lowercase hex"));
        }
    }
    Ok(s)
}

/// Strict lowercase UUIDv4 validator (version nibble `4`, variant nibble `[89ab]`).
pub fn parse_strict_lowercase_uuid_v4(s: &str) -> Result<&str> {
    let v = parse_strict_lowercase_uuid(s)?;
    let b = v.as_bytes();
    if b[14] != b'4' || !matches!(b[19], b'8' | b'9' | b'a' | b'b') {
        return Err(Error::usage("policy_id must be lowercase uuid v4"));
    }
    Ok(v)
}

/// Strict 20-char RFC 3339 UTC timestamp (`YYYY-MM-DDTHH:MM:SSZ`, zero fractional seconds).
pub fn parse_strict_utc_secs(s: &str) -> Result<i64> {
    let b = s.as_bytes();
    if b.len() != 20 || b[10] != b'T' || b[19] != b'Z' {
        return Err(Error::usage(
            "timestamp must be 20-char UTC YYYY-MM-DDTHH:MM:SSZ",
        ));
    }
    let epoch = parse_rfc3339_utc(s).map_err(|_| Error::usage("invalid UTC timestamp"))?;
    let round_trip =
        format_rfc3339_utc(epoch).map_err(|_| Error::usage("invalid UTC timestamp"))?;
    if round_trip != s {
        return Err(Error::usage("non-canonical UTC timestamp"));
    }
    Ok(epoch)
}

pub(crate) fn parse_strict_key_id(s: &str) -> Result<&str> {
    if s.is_empty() || s.len() > 64 {
        return Err(Error::usage("invalid policy key_id length"));
    }
    if !s
        .bytes()
        .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, b'.' | b'_' | b'-'))
    {
        return Err(Error::usage("invalid policy key_id characters"));
    }
    Ok(s)
}

pub(crate) fn decode_lower_hex_n<const N: usize>(s: &str) -> Result<[u8; N]> {
    let b = s.as_bytes();
    if b.len() != N * 2 {
        return Err(Error::usage("invalid hex length"));
    }
    let mut out = [0u8; N];
    for i in 0..N {
        let hi = lower_hex_nibble(b[i * 2])?;
        let lo = lower_hex_nibble(b[i * 2 + 1])?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn lower_hex_nibble(c: u8) -> Result<u8> {
    match c {
        b'0'..=b'9' => Ok(c - b'0'),
        b'a'..=b'f' => Ok(c - b'a' + 10),
        _ => Err(Error::usage("hex must be lowercase ASCII")),
    }
}

pub fn parse_strict_lowercase_hex_32(s: &str) -> Result<[u8; 32]> {
    decode_lower_hex_n::<32>(s)
}

pub fn parse_strict_lowercase_hex_64(s: &str) -> Result<[u8; 64]> {
    decode_lower_hex_n::<64>(s)
}

/// Validate `1..=4` out-of-band pinned lowercase 64-char hex Ed25519 verifying keys.
pub fn validate_policy_signing_public_keys(keys: &[String]) -> Result<Vec<VerifyingKey>> {
    if keys.is_empty() || keys.len() > MAX_POLICY_SIGNING_KEYS {
        return Err(Error::usage(
            "policy_signing_public_keys must contain 1..=4 entries",
        ));
    }
    let mut out = Vec::with_capacity(keys.len());
    for raw in keys {
        let bytes = parse_strict_lowercase_hex_32(raw)?;
        let vk = VerifyingKey::from_bytes(&bytes)
            .map_err(|_| Error::usage("invalid Ed25519 public key"))?;
        out.push(vk);
    }
    Ok(out)
}

/// Compact canonical JSON with keys in ascending ASCII lexicographical order.
pub fn canonical_payload_json(payload: &PolicyPayloadV1) -> Result<String> {
    payload.validate()?;
    let mut parts = Vec::with_capacity(3);
    if let Some(v) = payload.cloud_sync_interval_secs {
        parts.push(format!("\"cloud_sync_interval_secs\":{v}"));
    }
    if let Some(v) = payload.cloud_sync_timeout_secs {
        parts.push(format!("\"cloud_sync_timeout_secs\":{v}"));
    }
    if let Some(v) = payload.scan_interval_secs {
        parts.push(format!("\"scan_interval_secs\":{v}"));
    }
    Ok(format!("{{{}}}", parts.join(",")))
}

pub fn compute_payload_sha256(payload: &PolicyPayloadV1) -> Result<String> {
    let json = canonical_payload_json(payload)?;
    Ok(sha256_hex(json.as_bytes()))
}

pub fn build_policy_signing_message(bundle: &SignedPolicyBundleV1) -> Result<String> {
    let payload_sha256 = compute_payload_sha256(&bundle.payload)?;
    let target = bundle.target_host_id.as_deref().unwrap_or("none");
    Ok(format!(
        "RETRIS-POLICY-V1\n\
         schema_version={}\n\
         policy_id={}\n\
         tenant_id={}\n\
         target_host_id={target}\n\
         revision={}\n\
         key_id={}\n\
         issued_at_utc={}\n\
         expires_at_utc={}\n\
         payload_sha256={payload_sha256}\n",
        bundle.schema_version,
        bundle.policy_id,
        bundle.tenant_id,
        bundle.revision,
        bundle.key_id,
        bundle.issued_at_utc,
        bundle.expires_at_utc
    ))
}

pub fn compute_bundle_hash_sha256(bundle: &SignedPolicyBundleV1) -> Result<String> {
    let msg = build_policy_signing_message(bundle)?;
    Ok(sha256_hex(msg.as_bytes()))
}

/// Fail-closed verification pipeline (steps 1–5):
/// byte cap -> strict schema -> target host scope -> clock/TTL -> Ed25519 `verify_strict()`.
/// Returns `(bundle, bundle_hash_sha256)`.
pub fn verify_policy_bundle(
    raw_bytes: &[u8],
    enrolled_host_id: &str,
    pinned_keys: &[VerifyingKey],
    now_unix: i64,
) -> Result<(SignedPolicyBundleV1, String)> {
    // 1. Byte cap
    if raw_bytes.is_empty() || raw_bytes.len() > MAX_POLICY_BUNDLE_BYTES {
        return Err(Error::new(ErrorKind::Internal, "bundle_size_invalid"));
    }

    // 2. Strict schema parse & field validation
    let bundle: SignedPolicyBundleV1 = serde_json::from_slice(raw_bytes)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid_policy_schema"))?;
    if bundle.schema_version != POLICY_SCHEMA_VERSION {
        return Err(Error::new(
            ErrorKind::Internal,
            "unsupported_schema_version",
        ));
    }
    parse_strict_lowercase_uuid_v4(&bundle.policy_id)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid_policy_id"))?;
    parse_strict_lowercase_uuid(&bundle.tenant_id)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid_tenant_id"))?;
    if let Some(ref target) = bundle.target_host_id {
        parse_strict_lowercase_uuid(target)
            .map_err(|_| Error::new(ErrorKind::Internal, "invalid_target_host_id"))?;
    }
    if bundle.revision < 1 {
        return Err(Error::new(ErrorKind::Internal, "invalid_revision"));
    }
    parse_strict_key_id(&bundle.key_id)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid_key_id"))?;
    bundle
        .payload
        .validate()
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid_policy_payload"))?;

    // 3. Target host scope check
    if let Some(ref target) = bundle.target_host_id {
        if !target.eq_ignore_ascii_case(enrolled_host_id)
            || target != &enrolled_host_id.to_ascii_lowercase()
        {
            return Err(Error::new(ErrorKind::Internal, "target_host_mismatch"));
        }
    }

    // 4. Clock & TTL bounds
    let issued = parse_strict_utc_secs(&bundle.issued_at_utc)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid_issued_at"))?;
    let expires = parse_strict_utc_secs(&bundle.expires_at_utc)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid_expires_at"))?;
    if expires <= issued {
        return Err(Error::new(ErrorKind::Internal, "invalid_ttl_order"));
    }
    if expires - issued > POLICY_TTL_MAX_SECS {
        return Err(Error::new(ErrorKind::Internal, "ttl_exceeds_max"));
    }
    if issued > now_unix.saturating_add(POLICY_FUTURE_SKEW_SECS) {
        return Err(Error::new(ErrorKind::Internal, "policy_not_yet_valid"));
    }
    if now_unix >= expires {
        return Err(Error::new(ErrorKind::Internal, "policy_expired"));
    }

    // 5. Asymmetric Ed25519 strict signature verification
    let sig_bytes = parse_strict_lowercase_hex_64(&bundle.signature_ed25519_hex)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid_signature_hex"))?;
    let sig = Signature::from_bytes(&sig_bytes);
    let msg = build_policy_signing_message(&bundle)
        .map_err(|_| Error::new(ErrorKind::Internal, "canonical_message_failed"))?;
    let bundle_hash = sha256_hex(msg.as_bytes());

    let verified = pinned_keys
        .iter()
        .any(|vk| vk.verify_strict(msg.as_bytes(), &sig).is_ok());
    if !verified {
        return Err(Error::new(
            ErrorKind::Internal,
            "signature_verification_failed",
        ));
    }

    Ok((bundle, bundle_hash))
}

fn state_file_path(dir: &Path) -> PathBuf {
    dir.join(POLICY_STATE_FILE)
}

fn prev_file_path(dir: &Path) -> PathBuf {
    dir.join(POLICY_PREV_FILE)
}

fn lock_file_path(dir: &Path) -> PathBuf {
    dir.join(POLICY_LOCK_FILE)
}

fn reject_if_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(Error::new(
            ErrorKind::Internal,
            "refusing_symlink_in_policy_state",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::new(ErrorKind::Internal, format!("stat_failed: {e}"))),
    }
}

fn verify_private_dir_mode(dir: &Path) -> Result<()> {
    reject_if_symlink(dir)?;
    let meta = fs::metadata(dir)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("stat_state_dir: {e}")))?;
    if !meta.is_dir() {
        return Err(Error::new(ErrorKind::Internal, "state_dir_not_directory"));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode != 0o700 {
        return Err(Error::new(
            ErrorKind::Internal,
            "state_dir_must_be_mode_0700",
        ));
    }
    Ok(())
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| Error::new(ErrorKind::Internal, format!("create_state_dir: {e}")))?;
        reject_if_symlink(dir)?;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| Error::new(ErrorKind::Internal, format!("chmod_state_dir: {e}")))?;
    }
    verify_private_dir_mode(dir)
}

fn acquire_lock(state_dir: &Path) -> Result<File> {
    ensure_private_dir(state_dir)?;
    let lp = lock_file_path(state_dir);
    reject_if_symlink(&lp)?;
    let file = OpenOptions::new()
        .create(true)
        .read(true)
        .write(true)
        .truncate(false)
        .mode(0o600)
        .open(&lp)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("open_policy_lock: {e}")))?;
    let mode = file
        .metadata()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("stat_policy_lock: {e}")))?
        .permissions()
        .mode()
        & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::new(
            ErrorKind::Internal,
            "policy_lock_permissive_mode",
        ));
    }
    file.lock()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("lock_policy_state: {e}")))?;
    Ok(file)
}

fn fsync_dir(dir: &Path) -> Result<()> {
    let f = File::open(dir)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("open_dir_for_fsync: {e}")))?;
    f.sync_all()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("fsync_state_dir: {e}")))
}

fn write_state_atomic(state_dir: &Path, filename: &str, state: &PolicyState) -> Result<()> {
    verify_private_dir_mode(state_dir)?;
    let target = state_dir.join(filename);
    reject_if_symlink(&target)?;
    let tmp = state_dir.join(format!("{filename}.tmp.{}", std::process::id()));
    reject_if_symlink(&tmp)?;

    let bytes = serde_json::to_vec(state)
        .map_err(|_| Error::new(ErrorKind::Internal, "serialize_policy_state"))?;
    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("open_tmp_policy_state: {e}")))?;
    f.write_all(&bytes)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("write_tmp_policy_state: {e}")))?;
    f.sync_all()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("fsync_tmp_policy_state: {e}")))?;
    drop(f);

    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::new(ErrorKind::Internal, format!("chmod_tmp_policy_state: {e}")))?;
    fs::rename(&tmp, &target)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("rename_policy_state: {e}")))?;
    fsync_dir(state_dir)
}

fn read_state_file(state_dir: &Path, path: &Path) -> Result<Option<PolicyState>> {
    reject_if_symlink(state_dir)?;
    if !state_dir.exists() {
        return Ok(None);
    }
    verify_private_dir_mode(state_dir)?;
    reject_if_symlink(path)?;
    if !path.exists() {
        return Ok(None);
    }
    let meta = fs::metadata(path)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("stat_policy_state: {e}")))?;
    if !meta.is_file() {
        return Err(Error::new(ErrorKind::Internal, "policy_state_not_file"));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::new(
            ErrorKind::Internal,
            "policy_state_permissive_mode",
        ));
    }
    if meta.len() > MAX_POLICY_BUNDLE_BYTES as u64 {
        return Err(Error::new(ErrorKind::Internal, "policy_state_too_large"));
    }
    let raw = fs::read(path)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("read_policy_state: {e}")))?;
    if raw.len() > MAX_POLICY_BUNDLE_BYTES {
        return Err(Error::new(ErrorKind::Internal, "policy_state_too_large"));
    }
    let state: PolicyState = serde_json::from_slice(&raw)
        .map_err(|_| Error::new(ErrorKind::Internal, "policy_state_corrupt"))?;
    if state.schema_version != POLICY_SCHEMA_VERSION {
        return Err(Error::new(ErrorKind::Internal, "policy_state_bad_version"));
    }
    if let Some(ref p) = state.payload {
        p.validate()
            .map_err(|_| Error::new(ErrorKind::Internal, "policy_state_invalid_payload"))?;
    }
    Ok(Some(state))
}

/// Render a JSON summary of [`PolicyState`] using `serde_json` (properly escaped).
pub fn render_policy_state_json(state: &PolicyState) -> String {
    let view = serde_json::json!({
        "schema_version": state.schema_version,
        "pinned_tenant_id": state.pinned_tenant_id,
        "active_revision": state.active_revision,
        "min_accepted_revision": state.min_accepted_revision,
        "policy_id": state.policy_id,
        "key_id": state.key_id,
        "expires_at_utc": state.expires_at_utc,
    });
    view.to_string()
}

/// Read-only load of `policy.state` (used by `policy-status`).
pub fn load_policy_state(state_dir: &Path) -> Result<PolicyState> {
    reject_if_symlink(state_dir)?;
    if !state_dir.exists() {
        return Ok(PolicyState::default());
    }
    let _lock = acquire_lock(state_dir)?;
    Ok(read_state_file(state_dir, &state_file_path(state_dir))?.unwrap_or_default())
}

/// Reload `policy.state` and check offline active-policy expiry (step 1 of daemon sync tick).
pub fn load_effective_policy(state_dir: &Path, now_unix: i64) -> Result<EffectivePolicy> {
    let state = load_policy_state(state_dir)?;
    if state.active_revision == 0 {
        return Ok(EffectivePolicy::Inactive { state });
    }
    let Some(ref exp_str) = state.expires_at_utc else {
        return Err(Error::new(
            ErrorKind::Internal,
            "policy_state_missing_expiry",
        ));
    };
    let expires = parse_strict_utc_secs(exp_str)
        .map_err(|_| Error::new(ErrorKind::Internal, "policy_state_bad_expiry"))?;
    if now_unix >= expires {
        return Ok(EffectivePolicy::Expired { state });
    }
    let Some(payload) = state.payload.clone() else {
        return Err(Error::new(
            ErrorKind::Internal,
            "policy_state_missing_payload",
        ));
    };
    Ok(EffectivePolicy::Active { state, payload })
}

/// Read-only helper for `remote_ops.rs` forward cross-store tenant pin check.
/// Acquires `policy.state.lock` (called under `remote-ops.state.lock` — honors lock order).
/// Returns `Ok(None)` ONLY when `policy.state` is missing; fails closed on any error.
pub(crate) fn read_pinned_tenant_id_readonly(state_dir: &Path) -> Result<Option<String>> {
    reject_if_symlink(state_dir)?;
    if !state_dir.exists() {
        return Ok(None);
    }
    verify_private_dir_mode(state_dir)?;
    let path = state_file_path(state_dir);
    reject_if_symlink(&path)?;
    if !path.exists() {
        return Ok(None);
    }
    let _lock = acquire_lock(state_dir)?;
    match read_state_file(state_dir, &path)? {
        Some(s) => Ok(s.pinned_tenant_id),
        None => Ok(None),
    }
}

/// Verify and atomically persist a policy bundle (steps 1–7, locked via `policy.state.lock`).
pub fn apply_verified_policy(
    state_dir: &Path,
    raw_bytes: &[u8],
    enrolled_host_id: &str,
    pinned_keys: &[VerifyingKey],
    now_unix: i64,
) -> Result<PolicyApplyOutcome> {
    let (bundle, bundle_hash) =
        verify_policy_bundle(raw_bytes, enrolled_host_id, pinned_keys, now_unix)?;

    // Reverse cross-store tenant pin check BEFORE acquiring policy.state.lock
    // (preserves deadlock-free lock order: remote-ops.state.lock -> policy.state.lock).
    if let Some(remote_op_tenant) =
        crate::cloud::remote_ops::read_pinned_tenant_id_readonly(state_dir)?
    {
        if bundle.tenant_id != remote_op_tenant {
            return Err(Error::new(ErrorKind::Internal, "tenant_mismatch_rejected"));
        }
    }

    // 6. Lock, reload, first-use tenant pin, anti-replay & anti-equivocation
    let _lock = acquire_lock(state_dir)?;
    let current = read_state_file(state_dir, &state_file_path(state_dir))?.unwrap_or_default();

    if let Some(ref pinned_tenant) = current.pinned_tenant_id {
        if &bundle.tenant_id != pinned_tenant {
            return Err(Error::new(ErrorKind::Internal, "tenant_mismatch_rejected"));
        }
    }
    if bundle.revision < current.min_accepted_revision {
        return Err(Error::new(
            ErrorKind::Internal,
            "revision_rollback_rejected",
        ));
    }
    if bundle.revision == current.active_revision {
        if current.active_bundle_hash.as_deref() == Some(bundle_hash.as_str()) {
            return Ok(PolicyApplyOutcome::Unchanged {
                revision: bundle.revision,
            });
        }
        return Err(Error::new(
            ErrorKind::Internal,
            "revision_equivocation_rejected",
        ));
    }
    if bundle.revision < current.active_revision {
        return Err(Error::new(
            ErrorKind::Internal,
            "revision_rollback_rejected",
        ));
    }

    // 7. Atomic persist (save previous active snapshot, then new state, then dir fsync)
    if current.active_revision > 0 && current.payload.is_some() {
        write_state_atomic(state_dir, POLICY_PREV_FILE, &current)?;
    }
    let applied_at = format_rfc3339_utc(now_unix)
        .map_err(|_| Error::new(ErrorKind::Internal, "format_applied_at_failed"))?;
    let next = PolicyState {
        schema_version: POLICY_SCHEMA_VERSION,
        pinned_tenant_id: Some(bundle.tenant_id.clone()),
        active_revision: bundle.revision,
        min_accepted_revision: current.min_accepted_revision.max(bundle.revision),
        active_bundle_hash: Some(bundle_hash),
        policy_id: Some(bundle.policy_id.clone()),
        target_host_id: bundle.target_host_id.clone(),
        key_id: Some(bundle.key_id.clone()),
        issued_at_utc: Some(bundle.issued_at_utc.clone()),
        expires_at_utc: Some(bundle.expires_at_utc.clone()),
        applied_at_utc: Some(applied_at),
        payload: Some(bundle.payload.clone()),
    };
    write_state_atomic(state_dir, POLICY_STATE_FILE, &next)?;

    Ok(PolicyApplyOutcome::Applied {
        revision: bundle.revision,
        policy_id: bundle.policy_id,
        payload: bundle.payload,
    })
}

/// Offline-safe local rollback (`retris-cli cloud policy-rollback`).
/// Rejects `active_revision == 0`; pins `min_accepted_revision = max(min, active + 1)`;
/// restores valid unexpired `policy.prev.state` or clears active fields to defaults;
/// deletes `policy.prev.state` to prevent double-rollback flip-flopping.
pub fn rollback_local_policy(state_dir: &Path, now_unix: i64) -> Result<PolicyState> {
    let _lock = acquire_lock(state_dir)?;
    let current = read_state_file(state_dir, &state_file_path(state_dir))?
        .ok_or_else(|| Error::usage("no_active_policy_to_rollback"))?;
    if current.active_revision == 0 {
        return Err(Error::usage("no_active_policy_to_rollback"));
    }

    let new_min = current
        .min_accepted_revision
        .max(current.active_revision.saturating_add(1));

    let prev_path = prev_file_path(state_dir);
    let restored_prev = match read_state_file(state_dir, &prev_path) {
        Ok(Some(prev))
            if prev.active_revision > 0
                && prev.payload.is_some()
                && prev.pinned_tenant_id == current.pinned_tenant_id =>
        {
            let unexpired = prev
                .expires_at_utc
                .as_deref()
                .and_then(|s| parse_strict_utc_secs(s).ok())
                .is_some_and(|exp| now_unix < exp);
            if unexpired {
                Some(prev)
            } else {
                None
            }
        }
        _ => None,
    };

    let next = if let Some(prev) = restored_prev {
        PolicyState {
            schema_version: POLICY_SCHEMA_VERSION,
            pinned_tenant_id: current.pinned_tenant_id,
            active_revision: prev.active_revision,
            min_accepted_revision: new_min,
            active_bundle_hash: prev.active_bundle_hash,
            policy_id: prev.policy_id,
            target_host_id: prev.target_host_id,
            key_id: prev.key_id,
            issued_at_utc: prev.issued_at_utc,
            expires_at_utc: prev.expires_at_utc,
            applied_at_utc: prev.applied_at_utc,
            payload: prev.payload,
        }
    } else {
        PolicyState {
            schema_version: POLICY_SCHEMA_VERSION,
            pinned_tenant_id: current.pinned_tenant_id,
            min_accepted_revision: new_min,
            ..PolicyState::default()
        }
    };

    write_state_atomic(state_dir, POLICY_STATE_FILE, &next)?;
    match fs::symlink_metadata(&prev_path) {
        Ok(m) if m.file_type().is_symlink() => {
            return Err(Error::new(
                ErrorKind::Internal,
                "refusing_symlink_in_policy_state",
            ));
        }
        Ok(_) => {
            fs::remove_file(&prev_path).map_err(|e| {
                Error::new(
                    ErrorKind::Internal,
                    format!("remove_prev_policy_state: {e}"),
                )
            })?;
            fsync_dir(state_dir)?;
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => {
            return Err(Error::new(
                ErrorKind::Internal,
                format!("stat_prev_policy_state: {e}"),
            ));
        }
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    // Exact shared deterministic golden vector matching retris-cloud/packages/contracts/test/fleet-policy.test.ts.
    const GOLDEN_SEED: [u8; 32] = [
        0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
        0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
        0x1f, 0x20,
    ];
    const GOLDEN_PUB_HEX: &str = "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664";
    const GOLDEN_PAYLOAD_JSON: &str =
        r#"{"cloud_sync_interval_secs":180,"cloud_sync_timeout_secs":20,"scan_interval_secs":60}"#;
    const GOLDEN_PAYLOAD_SHA256: &str =
        "b56d98dabb2e7a16a471bc11bdd60f73daaa67d859f864cd3124b88b3de537dd";
    const GOLDEN_BUNDLE_HASH_SHA256: &str =
        "6b7e5057f011e2e2b7835dfd4e3761474dfaddb046b0526e707069428f277514";
    const GOLDEN_SIG_HEX: &str =
        "c2549eb3e17e4743b6d83277155e683a5f106fd4dcb6050afa7f7b50b793796de3bb332f8b39f5169cf0fab621f21676e6dbf2da23729f34c2cebba52e22260f";
    const HOST_ID: &str = "33333333-3333-4333-8333-333333333333";
    const TENANT_A: &str = "22222222-2222-4222-8222-222222222222";
    const TENANT_B: &str = "44444444-4444-4444-8444-444444444444";
    const NOW: i64 = 1_797_940_800; // 2026-12-22T12:00:00Z

    fn temp_dir(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("retris-policy-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o700)).expect("chmod 700");
        p
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_bundle(
        sk: &SigningKey,
        policy_id: &str,
        tenant_id: &str,
        target_host_id: Option<&str>,
        revision: u64,
        issued_at_utc: &str,
        expires_at_utc: &str,
        scan_interval_secs: u64,
    ) -> Vec<u8> {
        let mut b = SignedPolicyBundleV1 {
            schema_version: 1,
            policy_id: policy_id.to_string(),
            tenant_id: tenant_id.to_string(),
            target_host_id: target_host_id.map(str::to_string),
            revision,
            key_id: "golden-test-key-1".to_string(),
            issued_at_utc: issued_at_utc.to_string(),
            expires_at_utc: expires_at_utc.to_string(),
            payload: PolicyPayloadV1 {
                scan_interval_secs: Some(scan_interval_secs),
                cloud_sync_interval_secs: None,
                cloud_sync_timeout_secs: None,
            },
            signature_ed25519_hex: String::new(),
        };
        let msg = build_policy_signing_message(&b).expect("msg");
        let sig = sk.sign(msg.as_bytes());
        b.signature_ed25519_hex = to_hex(&sig.to_bytes());
        serde_json::to_vec(&b).expect("json")
    }

    fn to_hex(bytes: &[u8]) -> String {
        const HEX: &[u8; 16] = b"0123456789abcdef";
        let mut s = String::with_capacity(bytes.len() * 2);
        for &b in bytes {
            s.push(HEX[(b >> 4) as usize] as char);
            s.push(HEX[(b & 0x0f) as usize] as char);
        }
        s
    }

    #[test]
    fn matches_shared_cross_repo_golden_vector() {
        let golden = SignedPolicyBundleV1 {
            schema_version: 1,
            policy_id: "11111111-1111-4111-8111-111111111111".to_string(),
            tenant_id: TENANT_A.to_string(),
            target_host_id: None,
            revision: 1,
            key_id: "golden-test-key-1".to_string(),
            issued_at_utc: "2026-12-22T12:00:00Z".to_string(),
            expires_at_utc: "2026-12-29T12:00:00Z".to_string(),
            payload: PolicyPayloadV1 {
                scan_interval_secs: Some(60),
                cloud_sync_interval_secs: Some(180),
                cloud_sync_timeout_secs: Some(20),
            },
            signature_ed25519_hex: GOLDEN_SIG_HEX.to_string(),
        };
        assert_eq!(
            canonical_payload_json(&golden.payload).expect("canon"),
            GOLDEN_PAYLOAD_JSON
        );
        assert_eq!(
            compute_payload_sha256(&golden.payload).expect("psha"),
            GOLDEN_PAYLOAD_SHA256
        );
        assert_eq!(
            compute_bundle_hash_sha256(&golden).expect("bhash"),
            GOLDEN_BUNDLE_HASH_SHA256
        );
        let keys =
            validate_policy_signing_public_keys(&[GOLDEN_PUB_HEX.to_string()]).expect("keys");
        let raw = serde_json::to_vec(&golden).expect("vec");
        let (verified, hash) = verify_policy_bundle(&raw, HOST_ID, &keys, NOW).expect("verify ok");
        assert_eq!(verified.revision, 1);
        assert_eq!(hash, GOLDEN_BUNDLE_HASH_SHA256);
    }

    #[test]
    fn rejects_forbidden_fields_bad_timestamps_bad_uuids_and_tampering() {
        let sk = SigningKey::from_bytes(&GOLDEN_SEED);
        let keys =
            validate_policy_signing_public_keys(&[GOLDEN_PUB_HEX.to_string()]).expect("keys");

        // Forbidden / unknown fields
        for bad in [
            r#"{"firewall_control_enabled":true}"#,
            r#"{"remediation_enabled":true}"#,
            r#"{"allow_remote_policy":false}"#,
            r#"{"ssh_bruteforce_threshold":5}"#,
            r#"{"ssh_bruteforce_window_secs":60}"#,
            r#"{"command":"id"}"#,
        ] {
            let err = serde_json::from_str::<PolicyPayloadV1>(bad);
            assert!(err.is_err(), "must reject {bad}");
        }

        // Uppercase UUID rejected
        let upper = sign_bundle(
            &sk,
            "11111111-1111-4111-8111-11111111111A",
            TENANT_A,
            None,
            1,
            "2026-12-22T12:00:00Z",
            "2026-12-29T12:00:00Z",
            60,
        );
        assert!(verify_policy_bundle(&upper, HOST_ID, &keys, NOW).is_err());

        // Fractional seconds rejected
        let frac = sign_bundle(
            &sk,
            "11111111-1111-4111-8111-111111111111",
            TENANT_A,
            None,
            1,
            "2026-12-22T12:00:00.000Z",
            "2026-12-29T12:00:00Z",
            60,
        );
        assert!(verify_policy_bundle(&frac, HOST_ID, &keys, NOW).is_err());

        // TTL > 30d rejected
        let long_ttl = sign_bundle(
            &sk,
            "11111111-1111-4111-8111-111111111111",
            TENANT_A,
            None,
            1,
            "2026-12-22T12:00:00Z",
            "2027-01-22T12:00:01Z",
            60,
        );
        assert!(verify_policy_bundle(&long_ttl, HOST_ID, &keys, NOW).is_err());

        // Wrong target host rejected
        let wrong_host = sign_bundle(
            &sk,
            "11111111-1111-4111-8111-111111111111",
            TENANT_A,
            Some("99999999-9999-4999-8999-999999999999"),
            1,
            "2026-12-22T12:00:00Z",
            "2026-12-29T12:00:00Z",
            60,
        );
        assert!(verify_policy_bundle(&wrong_host, HOST_ID, &keys, NOW).is_err());

        // Tampered payload rejected
        let valid = sign_bundle(
            &sk,
            "11111111-1111-4111-8111-111111111111",
            TENANT_A,
            None,
            1,
            "2026-12-22T12:00:00Z",
            "2026-12-29T12:00:00Z",
            60,
        );
        let tampered = String::from_utf8(valid)
            .expect("utf8")
            .replace(":60", ":90")
            .into_bytes();
        assert!(verify_policy_bundle(&tampered, HOST_ID, &keys, NOW).is_err());
    }

    #[test]
    fn enforces_tenant_pin_anti_replay_equivocation_offline_expiry_and_rollback() {
        let dir = temp_dir("lifecycle");
        let sk = SigningKey::from_bytes(&GOLDEN_SEED);
        let keys =
            validate_policy_signing_public_keys(&[GOLDEN_PUB_HEX.to_string()]).expect("keys");

        // Rollback when active_revision == 0 fails without bumping min_accepted_revision
        assert!(rollback_local_policy(&dir, NOW).is_err());
        assert_eq!(
            load_policy_state(&dir)
                .expect("state")
                .min_accepted_revision,
            0
        );

        // Apply rev 1
        let r1 = sign_bundle(
            &sk,
            "11111111-1111-4111-8111-111111111111",
            TENANT_A,
            None,
            1,
            "2026-12-22T12:00:00Z",
            "2026-12-29T12:00:00Z",
            60,
        );
        let out1 = apply_verified_policy(&dir, &r1, HOST_ID, &keys, NOW).expect("apply r1");
        assert!(matches!(
            out1,
            PolicyApplyOutcome::Applied { revision: 1, .. }
        ));

        // Idempotent re-apply rev 1 -> Unchanged
        let out1_dup = apply_verified_policy(&dir, &r1, HOST_ID, &keys, NOW).expect("reapply r1");
        assert!(matches!(
            out1_dup,
            PolicyApplyOutcome::Unchanged { revision: 1 }
        ));

        // Equivocation (same rev 1, different payload) -> Rejected
        let r1_eq = sign_bundle(
            &sk,
            "11111111-1111-4111-8111-111111111111",
            TENANT_A,
            None,
            1,
            "2026-12-22T12:00:00Z",
            "2026-12-29T12:00:00Z",
            120,
        );
        assert!(apply_verified_policy(&dir, &r1_eq, HOST_ID, &keys, NOW).is_err());

        // Cross-tenant bundle after pinning TENANT_A -> Rejected
        let r2_other_tenant = sign_bundle(
            &sk,
            "22222222-2222-4222-8222-222222222222",
            TENANT_B,
            None,
            2,
            "2026-12-22T12:00:00Z",
            "2026-12-29T12:00:00Z",
            120,
        );
        assert!(apply_verified_policy(&dir, &r2_other_tenant, HOST_ID, &keys, NOW).is_err());

        // Apply rev 2 (short TTL 10 min)
        let r2 = sign_bundle(
            &sk,
            "22222222-2222-4222-8222-222222222222",
            TENANT_A,
            Some(HOST_ID),
            2,
            "2026-12-22T12:00:00Z",
            "2026-12-22T12:10:00Z",
            120,
        );
        let out2 = apply_verified_policy(&dir, &r2, HOST_ID, &keys, NOW).expect("apply r2");
        assert!(matches!(
            out2,
            PolicyApplyOutcome::Applied { revision: 2, .. }
        ));

        // Offline active expiry returns Expired
        let eff_exp = load_effective_policy(&dir, NOW + 601).expect("load exp");
        assert!(matches!(eff_exp, EffectivePolicy::Expired { .. }));

        // Local rollback restores unexpired rev 1 and sets min_accepted_revision = 3
        let after_rb = rollback_local_policy(&dir, NOW + 10).expect("rollback");
        assert_eq!(after_rb.active_revision, 1);
        assert_eq!(after_rb.min_accepted_revision, 3);
        assert!(!prev_file_path(&dir).exists());

        // Re-pulling rolled-back rev 2 MUST be rejected!
        assert!(apply_verified_policy(&dir, &r2, HOST_ID, &keys, NOW + 20).is_err());

        // Double rollback clears to defaults while keeping min_accepted_revision = 3
        let after_rb2 = rollback_local_policy(&dir, NOW + 20).expect("rollback 2");
        assert_eq!(after_rb2.active_revision, 0);
        assert_eq!(after_rb2.min_accepted_revision, 3);
        assert!(after_rb2.payload.is_none());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_symlink_and_corrupt_state_without_resetting_floor() {
        let dir = temp_dir("symlink");
        let target = dir.join("evil");
        fs::write(&target, "{}").expect("write");
        std::os::unix::fs::symlink(&target, state_file_path(&dir)).expect("symlink");
        assert!(load_policy_state(&dir).is_err());

        let _ = fs::remove_file(state_file_path(&dir));
        fs::write(state_file_path(&dir), "not-json").expect("corrupt");
        fs::set_permissions(state_file_path(&dir), fs::Permissions::from_mode(0o600))
            .expect("chmod 600");
        assert!(load_policy_state(&dir).is_err());

        // Non-empty state corrupted on disk fails closed on apply_verified_policy (never resets floor)
        let sk = SigningKey::from_bytes(&GOLDEN_SEED);
        let keys =
            validate_policy_signing_public_keys(&[GOLDEN_PUB_HEX.to_string()]).expect("keys");
        let r1 = sign_bundle(
            &sk,
            "11111111-1111-4111-8111-111111111111",
            TENANT_A,
            None,
            1,
            "2026-12-22T12:00:00Z",
            "2026-12-29T12:00:00Z",
            60,
        );
        let _ = fs::remove_file(state_file_path(&dir));
        assert!(apply_verified_policy(&dir, &r1, HOST_ID, &keys, NOW).is_ok());
        fs::write(state_file_path(&dir), "{corrupt").expect("corrupt non-empty");
        fs::set_permissions(state_file_path(&dir), fs::Permissions::from_mode(0o600))
            .expect("chmod 600");
        let r2 = sign_bundle(
            &sk,
            "22222222-2222-4222-8222-222222222222",
            TENANT_A,
            None,
            2,
            "2026-12-22T12:00:00Z",
            "2026-12-29T12:00:00Z",
            90,
        );
        assert!(apply_verified_policy(&dir, &r2, HOST_ID, &keys, NOW).is_err());

        // Non-canonical high-order Ed25519 signature scalar S (all 0xff) rejected by verify_strict()
        let mut sig_bad = parse_strict_lowercase_hex_64(GOLDEN_SIG_HEX).expect("sig");
        sig_bad[32..64].fill(0xff);
        let bad_bundle = SignedPolicyBundleV1 {
            schema_version: 1,
            policy_id: "11111111-1111-4111-8111-111111111111".to_string(),
            tenant_id: TENANT_A.to_string(),
            target_host_id: None,
            revision: 1,
            key_id: "golden-test-key-1".to_string(),
            issued_at_utc: "2026-12-22T12:00:00Z".to_string(),
            expires_at_utc: "2026-12-29T12:00:00Z".to_string(),
            payload: PolicyPayloadV1 {
                scan_interval_secs: Some(60),
                cloud_sync_interval_secs: Some(180),
                cloud_sync_timeout_secs: Some(20),
            },
            signature_ed25519_hex: to_hex(&sig_bad),
        };
        let bad_raw = serde_json::to_vec(&bad_bundle).expect("json");
        assert!(verify_policy_bundle(&bad_raw, HOST_ID, &keys, NOW).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
