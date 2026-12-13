//! Class A plain-file Remediation State Store (TASK-015 D-015-04).
//!
//! File mode `0600`, directory mode `0700`, daemon-owned only.
//! Atomic writes (`temp + fsync + rename + dir fsync`), bounded to
//! `MAX_REMEDIATION_RECORDS` (1,000), 30-day terminal pruning, and
//! fail-closed quarantine on corrupt files.

use std::fs;
use std::io::Write;
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};

use retris_core::{
    sanitise_summary, BlockProtocol, BlockRequest, RemediationAction, RemediationContext,
    RemediationId, RemediationRecord, RemediationState, MAX_BLAST_RADIUS_CHARS, MAX_SUMMARY_CHARS,
};

pub const STORE_DIR_MODE: u32 = 0o700;
pub const STORE_FILE_MODE: u32 = 0o600;
pub const MAX_REMEDIATION_RECORDS: usize = 1_000;
pub const TERMINAL_RETENTION_SECS: u64 = 30 * 86_400;
const HEADER_PREFIX: &str = "RETRIS_REMED_V1 ";

/// Outcome of loading the Remediation State Store.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StoreLoad {
    Missing,
    Loaded(StoreData),
    CorruptQuarantined,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoreData {
    pub next_id: u64,
    pub records: Vec<RemediationRecord>,
}

impl Default for StoreData {
    fn default() -> Self {
        Self {
            next_id: 1,
            records: Vec::new(),
        }
    }
}

#[derive(Debug, Clone)]
pub struct RemediationStore {
    path: PathBuf,
}

impl RemediationStore {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    /// Loads and validates the store. Too-permissive or corrupt files are
    /// quarantined aside (`.corrupt.<ts>`) and never silently trusted.
    pub fn load(&self, now_secs: u64) -> StoreLoad {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            match fs::metadata(&self.path) {
                Ok(meta) => {
                    if meta.permissions().mode() & 0o077 != 0 {
                        self.quarantine(now_secs);
                        return StoreLoad::CorruptQuarantined;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => return StoreLoad::Missing,
                Err(_) => {
                    self.quarantine(now_secs);
                    return StoreLoad::CorruptQuarantined;
                }
            }
        }
        let content = match fs::read_to_string(&self.path) {
            Ok(c) => c,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return StoreLoad::Missing,
            Err(_) => {
                self.quarantine(now_secs);
                return StoreLoad::CorruptQuarantined;
            }
        };
        match parse_store(&content) {
            Some(data) => StoreLoad::Loaded(data),
            None => {
                self.quarantine(now_secs);
                StoreLoad::CorruptQuarantined
            }
        }
    }

    /// Prunes expired terminal records (> 30 days) and bounds to `MAX_REMEDIATION_RECORDS`.
    pub fn prune(data: &mut StoreData, now_secs: u64) {
        data.records.retain(|r| {
            !(r.state.is_terminal()
                && now_secs.saturating_sub(r.updated_at) > TERMINAL_RETENTION_SECS)
        });
        while data.records.len() > MAX_REMEDIATION_RECORDS {
            if let Some(idx) = data.records.iter().position(|r| r.state.is_terminal()) {
                data.records.remove(idx);
            } else {
                data.records.remove(0);
            }
        }
    }

    /// Atomically persists the store (`temp + fsync + rename + dir fsync`).
    pub fn save(&self, data: &StoreData) -> std::io::Result<()> {
        atomic_write(&self.path, &serialize_store(data))
    }

    fn quarantine(&self, now_secs: u64) {
        let mut q = self.path.as_os_str().to_os_string();
        q.push(format!(".corrupt.{now_secs}"));
        let _ = fs::rename(&self.path, PathBuf::from(q));
    }
}

/// Class A atomic write: `temp(0600) + fsync + rename + dir fsync`, parent `0700`.
pub(super) fn atomic_write(path: &Path, serialized: &str) -> std::io::Result<()> {
    let dir = match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
        _ => PathBuf::from("."),
    };
    fs::create_dir_all(&dir)?;
    restrict_dir(&dir);

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidInput, "bad path"))?;
    let tmp = dir.join(format!(".{file_name}.tmp.{}", std::process::id()));

    let res = (|| -> std::io::Result<()> {
        let mut opts = fs::OpenOptions::new();
        opts.write(true).create(true).truncate(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(STORE_FILE_MODE);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(serialized.as_bytes())?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, path)?;
        if let Ok(d) = fs::File::open(&dir) {
            let _ = d.sync_all();
        }
        Ok(())
    })();

    if res.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    res
}

/// Mode check shared by Class A stores: any group/other bit is untrusted.
#[cfg(unix)]
pub(super) fn mode_too_permissive(path: &Path) -> Option<bool> {
    use std::os::unix::fs::PermissionsExt;
    match fs::metadata(path) {
        Ok(m) => Some(m.permissions().mode() & 0o077 != 0),
        Err(_) => None,
    }
}

fn restrict_dir(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(dir) {
            let mut perms = meta.permissions();
            if perms.mode() & 0o077 != 0 {
                perms.set_mode(STORE_DIR_MODE);
                let _ = fs::set_permissions(dir, perms);
            }
        }
    }
    #[cfg(not(unix))]
    let _ = dir;
}

pub(super) fn escape_field(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '|' => out.push_str("\\p"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            _ => out.push(c),
        }
    }
    out
}

pub(super) fn unescape_field(s: &str) -> Option<String> {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next()? {
                '\\' => out.push('\\'),
                'p' => out.push('|'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                _ => return None,
            }
        } else {
            out.push(c);
        }
    }
    Some(out)
}

fn serialize_store(data: &StoreData) -> String {
    let mut out = format!("{HEADER_PREFIX}{}\n", data.next_id);
    for rec in &data.records {
        let RemediationAction::TemporaryFirewallBlock(b) = rec.context.action;
        let actor = rec.actor_uid.map_or("-".to_string(), |u| u.to_string());
        let applied = rec.applied_at.map_or("-".to_string(), |t| t.to_string());
        let verified = rec.verified_at.map_or("-".to_string(), |t| t.to_string());
        out.push_str(&format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}\n",
            rec.context.id.get(),
            rec.state.as_str(),
            rec.context.risk_score,
            b.source,
            b.protocol.name(),
            b.port,
            b.duration_secs,
            rec.created_at,
            rec.updated_at,
            actor,
            applied,
            verified,
            escape_field(&rec.context.affected_asset),
            escape_field(&rec.context.attack_vector),
            escape_field(&rec.context.evidence),
            escape_field(&rec.context.blast_radius),
            escape_field(&rec.reason),
        ));
    }
    out
}

fn parse_opt_u64(s: &str) -> Option<Option<u64>> {
    if s == "-" {
        Some(None)
    } else {
        s.parse::<u64>().ok().map(Some)
    }
}

fn parse_opt_u32(s: &str) -> Option<Option<u32>> {
    if s == "-" {
        Some(None)
    } else {
        s.parse::<u32>().ok().map(Some)
    }
}

fn parse_store(content: &str) -> Option<StoreData> {
    let mut lines = content.lines();
    let header = lines.next()?;
    let next_id = header
        .strip_prefix(HEADER_PREFIX)?
        .trim()
        .parse::<u64>()
        .ok()?;
    if next_id == 0 {
        return None;
    }
    let mut records = Vec::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        let cols: Vec<&str> = line.split('|').collect();
        if cols.len() != 17 {
            return None;
        }
        let id = RemediationId::new(cols[0].parse::<u64>().ok()?).ok()?;
        let state = RemediationState::parse(cols[1])?;
        let risk_score = cols[2].parse::<u8>().ok()?;
        if risk_score > 100 {
            return None;
        }
        let source = cols[3].parse::<Ipv4Addr>().ok()?;
        let protocol = BlockProtocol::parse(cols[4]).ok()?;
        let port = cols[5].parse::<u16>().ok()?;
        let duration_secs = cols[6].parse::<u64>().ok()?;
        let created_at = cols[7].parse::<u64>().ok()?;
        let updated_at = cols[8].parse::<u64>().ok()?;
        let actor_uid = parse_opt_u32(cols[9])?;
        let applied_at = parse_opt_u64(cols[10])?;
        let verified_at = parse_opt_u64(cols[11])?;
        let affected_asset = sanitise_summary(&unescape_field(cols[12])?, MAX_SUMMARY_CHARS);
        let attack_vector = sanitise_summary(&unescape_field(cols[13])?, MAX_SUMMARY_CHARS);
        let evidence = sanitise_summary(&unescape_field(cols[14])?, MAX_SUMMARY_CHARS);
        let blast_radius = sanitise_summary(&unescape_field(cols[15])?, MAX_BLAST_RADIUS_CHARS);
        let reason = sanitise_summary(&unescape_field(cols[16])?, MAX_SUMMARY_CHARS);

        records.push(RemediationRecord {
            context: RemediationContext {
                id,
                risk_score,
                affected_asset,
                attack_vector,
                action: RemediationAction::TemporaryFirewallBlock(BlockRequest {
                    source,
                    protocol,
                    port,
                    duration_secs,
                }),
                evidence,
                blast_radius,
            },
            state,
            created_at,
            updated_at,
            actor_uid,
            reason,
            applied_at,
            verified_at,
        });
    }
    Some(StoreData { next_id, records })
}
