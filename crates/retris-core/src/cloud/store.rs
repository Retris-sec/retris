//! Class A (`0700`/`0600`) cloud credential store (TASK-023).

use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use crate::cloud::hmac::decode_hex_32;
use crate::cloud::schema::{push_json_str, validate_uuid};
use crate::{Error, ErrorKind, Result};

/// Opt-in default: cloud sync is disabled unless explicitly enrolled.
pub const DEFAULT_CLOUD_SYNC_ENABLED: bool = false;
const CRED_FILE_NAME: &str = "cloud-sync.state";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CloudCredentials {
    pub api_base_url: String,
    pub host_id: String,
    pub secret_hex: String,
    pub enabled: bool,
    pub enrolled_utc: String,
    pub last_sync_utc: String,
    pub last_state_hash: String,
    pub revoked: bool,
}

impl Default for CloudCredentials {
    fn default() -> Self {
        Self {
            api_base_url: String::new(),
            host_id: String::new(),
            secret_hex: String::new(),
            enabled: DEFAULT_CLOUD_SYNC_ENABLED,
            enrolled_utc: String::new(),
            last_sync_utc: String::new(),
            last_state_hash: String::new(),
            revoked: false,
        }
    }
}

pub fn credentials_path(state_dir: &Path) -> PathBuf {
    state_dir.join(CRED_FILE_NAME)
}

/// Atomically persist Class A cloud credentials (`0700` dir, `0600` file, symlink-safe).
pub fn save_credentials(state_dir: &Path, creds: &CloudCredentials) -> Result<()> {
    let host_id = validate_uuid(&creds.host_id)?;
    decode_hex_32(&creds.secret_hex)?;
    if creds.api_base_url.is_empty() || creds.api_base_url.contains('\n') {
        return Err(Error::new(ErrorKind::Usage, "invalid api_base_url"));
    }

    ensure_private_dir(state_dir)?;
    let target = credentials_path(state_dir);
    reject_if_symlink(&target)?;

    let tmp = state_dir.join(format!("{CRED_FILE_NAME}.tmp.{}", std::process::id()));
    reject_if_symlink(&tmp)?;

    let serialized = format!(
        "api_base_url={}\nhost_id={}\nsecret_hex={}\nenabled={}\nenrolled_utc={}\nlast_sync_utc={}\nlast_state_hash={}\nrevoked={}\n",
        sanitise_line(&creds.api_base_url),
        host_id,
        creds.secret_hex.to_ascii_lowercase(),
        creds.enabled,
        sanitise_line(&creds.enrolled_utc),
        sanitise_line(&creds.last_sync_utc),
        sanitise_line(&creds.last_state_hash),
        creds.revoked
    );

    let mut f = OpenOptions::new()
        .create(true)
        .write(true)
        .truncate(true)
        .mode(0o600)
        .open(&tmp)
        .map_err(|e| {
            Error::new(
                ErrorKind::Internal,
                format!("open tmp credential file: {e}"),
            )
        })?;
    f.write_all(serialized.as_bytes())
        .map_err(|e| Error::new(ErrorKind::Internal, format!("write credential file: {e}")))?;
    f.sync_all()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("sync credential file: {e}")))?;
    drop(f);

    fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))
        .map_err(|e| Error::new(ErrorKind::Internal, format!("chmod credential file: {e}")))?;
    fs::rename(&tmp, &target)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("rename credential file: {e}")))?;
    Ok(())
}

/// Load Class A cloud credentials, failing closed on symlinks or permissive file modes.
pub fn load_credentials(state_dir: &Path) -> Result<Option<CloudCredentials>> {
    let target = credentials_path(state_dir);
    let meta = match fs::symlink_metadata(&target) {
        Ok(m) => m,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => {
            return Err(Error::new(
                ErrorKind::Internal,
                format!("stat credential file: {e}"),
            ))
        }
    };
    if meta.file_type().is_symlink() || !meta.file_type().is_file() {
        return Err(Error::new(
            ErrorKind::Internal,
            "credential path must be a regular non-symlink file",
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(Error::new(
            ErrorKind::Internal,
            format!("credential file permissions {mode:04o} are too permissive (require 0600)"),
        ));
    }

    let raw = fs::read_to_string(&target)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("read credential file: {e}")))?;
    let mut creds = CloudCredentials::default();
    for line in raw.lines() {
        let Some((k, v)) = line.split_once('=') else {
            continue;
        };
        match k {
            "api_base_url" => creds.api_base_url = v.to_string(),
            "host_id" => creds.host_id = validate_uuid(v)?,
            "secret_hex" => {
                decode_hex_32(v)?;
                creds.secret_hex = v.to_ascii_lowercase();
            }
            "enabled" => creds.enabled = v == "true",
            "enrolled_utc" => creds.enrolled_utc = v.to_string(),
            "last_sync_utc" => creds.last_sync_utc = v.to_string(),
            "last_state_hash" => creds.last_state_hash = v.to_string(),
            "revoked" => creds.revoked = v == "true",
            _ => {}
        }
    }
    if creds.api_base_url.is_empty() || creds.host_id.is_empty() || creds.secret_hex.is_empty() {
        return Err(Error::new(
            ErrorKind::Usage,
            "corrupt or incomplete cloud-sync.state",
        ));
    }
    Ok(Some(creds))
}

/// Render status text without ever exposing `secret_hex`.
pub fn render_status_text(creds: Option<&CloudCredentials>) -> String {
    match creds {
        None => "cloud_sync: not_enrolled (enabled=false)\n".to_string(),
        Some(c) => format!(
            "cloud_sync: enrolled\n  enabled: {}\n  revoked: {}\n  api_base_url: {}\n  host_id: {}\n  enrolled_utc: {}\n  last_sync_utc: {}\n",
            c.enabled,
            c.revoked,
            c.api_base_url,
            c.host_id,
            if c.enrolled_utc.is_empty() { "never" } else { &c.enrolled_utc },
            if c.last_sync_utc.is_empty() { "never" } else { &c.last_sync_utc },
        ),
    }
}

/// Render status JSON without ever exposing `secret_hex`.
pub fn render_status_json(creds: Option<&CloudCredentials>) -> String {
    match creds {
        None => "{\"enrolled\":false,\"enabled\":false,\"revoked\":false}".to_string(),
        Some(c) => {
            let mut out = String::from("{\"enrolled\":true,");
            out.push_str(&format!(
                "\"enabled\":{},\"revoked\":{},",
                c.enabled, c.revoked
            ));
            out.push_str("\"api_base_url\":");
            push_json_str(&mut out, &c.api_base_url);
            out.push_str(",\"host_id\":");
            push_json_str(&mut out, &c.host_id);
            out.push_str(",\"enrolled_utc\":");
            push_json_str(&mut out, &c.enrolled_utc);
            out.push_str(",\"last_sync_utc\":");
            push_json_str(&mut out, &c.last_sync_utc);
            out.push('}');
            out
        }
    }
}

fn ensure_private_dir(dir: &Path) -> Result<()> {
    if !dir.exists() {
        fs::create_dir_all(dir)
            .map_err(|e| Error::new(ErrorKind::Internal, format!("create state dir: {e}")))?;
    }
    reject_if_symlink(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
        .map_err(|e| Error::new(ErrorKind::Internal, format!("chmod state dir: {e}")))?;
    Ok(())
}

fn reject_if_symlink(path: &Path) -> Result<()> {
    match fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Err(Error::new(
            ErrorKind::Internal,
            "refusing symlink in Class A state path",
        )),
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(Error::new(ErrorKind::Internal, format!("stat path: {e}"))),
    }
}

fn sanitise_line(s: &str) -> String {
    s.chars().filter(|c| *c != '\n' && *c != '\r').collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_dir(name: &str) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("retris-cloud-store-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        p
    }

    #[test]
    fn roundtrip_and_redacts_secret() {
        let dir = temp_dir("roundtrip");
        let secret = "d".repeat(64);
        let creds = CloudCredentials {
            api_base_url: "https://api.retris.cloud".to_string(),
            host_id: "11111111-1111-4111-8111-111111111111".to_string(),
            secret_hex: secret.clone(),
            enabled: true,
            enrolled_utc: "2026-12-13T07:00:00Z".to_string(),
            last_sync_utc: String::new(),
            last_state_hash: String::new(),
            revoked: false,
        };
        save_credentials(&dir, &creds).expect("save ok");
        let loaded = load_credentials(&dir).expect("load ok").expect("present");
        assert_eq!(loaded, creds);

        let text = render_status_text(Some(&loaded));
        let json = render_status_json(Some(&loaded));
        assert!(!text.contains(&secret));
        assert!(!json.contains(&secret));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn rejects_permissive_file_mode() {
        let dir = temp_dir("permissive");
        let creds = CloudCredentials {
            api_base_url: "https://api.retris.cloud".to_string(),
            host_id: "11111111-1111-4111-8111-111111111111".to_string(),
            secret_hex: "e".repeat(64),
            enabled: true,
            ..Default::default()
        };
        save_credentials(&dir, &creds).expect("save ok");
        let path = credentials_path(&dir);
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).expect("chmod 644");
        let err = load_credentials(&dir).expect_err("must reject 0644");
        assert_eq!(err.kind(), ErrorKind::Internal);
        let _ = fs::remove_dir_all(&dir);
    }
}
