//! Unprivileged opt-in cloud sync CLI (`retris-cli cloud`, TASK-023).

use std::env;
use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
#[allow(clippy::disallowed_types)]
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use retris_core::cloud::{
    compute_state_hash, encode_ingest_batch, load_credentials, render_status_json,
    render_status_text, save_credentials, sign_request_hmac, validate_uuid, CloudCredentials,
    HostHeartbeat, IngestBatch, PostureSummary, CLOUD_SCHEMA_VERSION,
};
use retris_core::vuln::sync::{format_rfc3339_utc, validate_source_url};
use retris_core::{Error, ErrorKind, Result, VERSION};

const DEFAULT_CURL_PATH: &str = "/usr/bin/curl";
const DEFAULT_TIMEOUT_SECS: u64 = 15;
const MAX_TIMEOUT_SECS: u64 = 120;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudFormat {
    Text,
    Json,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CloudArgs {
    Enroll {
        api_url: String,
        host_id: String,
        secret_hex: String,
        state_dir: Option<PathBuf>,
        allow_localhost: bool,
    },
    RotateKey {
        secret_hex: String,
        state_dir: Option<PathBuf>,
    },
    Disable {
        state_dir: Option<PathBuf>,
    },
    Status {
        state_dir: Option<PathBuf>,
        format: CloudFormat,
    },
    PushOnce {
        state_dir: Option<PathBuf>,
        curl_path: Option<PathBuf>,
        timeout_secs: u64,
        allow_localhost: bool,
        format: CloudFormat,
    },
}

pub fn parse_cloud_args(args: &[String]) -> Result<CloudArgs> {
    let Some((sub, rest)) = args.split_first() else {
        return Err(Error::usage(
            "cloud requires a subcommand (enroll|rotate-key|status|push-once|disable)",
        ));
    };

    match sub.as_str() {
        "enroll" => parse_enroll(rest),
        "rotate-key" => parse_rotate_key(rest),
        "disable" => Ok(CloudArgs::Disable {
            state_dir: parse_state_dir_only(rest)?,
        }),
        "status" => parse_status(rest),
        "push-once" => parse_push_once(rest),
        _ => Err(Error::usage("unknown cloud subcommand")),
    }
}

fn parse_enroll(args: &[String]) -> Result<CloudArgs> {
    let mut api_url = None;
    let mut host_id = None;
    let mut secret_hex = None;
    let mut state_dir = None;
    let mut allow_localhost = false;
    let mut i = 0;

    while i < args.len() {
        match args[i].as_str() {
            "--api-url" => {
                api_url = Some(next_val(args, &mut i, "--api-url")?);
            }
            "--host-id" => {
                host_id = Some(next_val(args, &mut i, "--host-id")?);
            }
            "--secret-hex" => {
                secret_hex = Some(next_val(args, &mut i, "--secret-hex")?);
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_val(args, &mut i, "--state-dir")?));
            }
            "--allow-localhost" => {
                allow_localhost = true;
            }
            _ => return Err(Error::usage("invalid flag for cloud enroll")),
        }
        i += 1;
    }

    Ok(CloudArgs::Enroll {
        api_url: api_url.ok_or_else(|| Error::usage("cloud enroll requires --api-url"))?,
        host_id: host_id.ok_or_else(|| Error::usage("cloud enroll requires --host-id"))?,
        secret_hex: secret_hex.ok_or_else(|| Error::usage("cloud enroll requires --secret-hex"))?,
        state_dir,
        allow_localhost,
    })
}

fn parse_rotate_key(args: &[String]) -> Result<CloudArgs> {
    let mut secret_hex = None;
    let mut state_dir = None;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--secret-hex" => {
                secret_hex = Some(next_val(args, &mut i, "--secret-hex")?);
            }
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_val(args, &mut i, "--state-dir")?));
            }
            _ => return Err(Error::usage("invalid flag for cloud rotate-key")),
        }
        i += 1;
    }
    Ok(CloudArgs::RotateKey {
        secret_hex: secret_hex
            .ok_or_else(|| Error::usage("cloud rotate-key requires --secret-hex"))?,
        state_dir,
    })
}

fn parse_state_dir_only(args: &[String]) -> Result<Option<PathBuf>> {
    match args {
        [] => Ok(None),
        [flag, val] if flag == "--state-dir" && !val.is_empty() => Ok(Some(PathBuf::from(val))),
        _ => Err(Error::usage("invalid flags for cloud disable")),
    }
}

fn parse_status(args: &[String]) -> Result<CloudArgs> {
    let mut state_dir = None;
    let mut format = CloudFormat::Text;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_val(args, &mut i, "--state-dir")?));
            }
            "--format" => {
                let f = next_val(args, &mut i, "--format")?;
                format = parse_format(&f)?;
            }
            _ => return Err(Error::usage("invalid flag for cloud status")),
        }
        i += 1;
    }
    Ok(CloudArgs::Status { state_dir, format })
}

fn parse_push_once(args: &[String]) -> Result<CloudArgs> {
    let mut state_dir = None;
    let mut curl_path = None;
    let mut timeout_secs = DEFAULT_TIMEOUT_SECS;
    let mut allow_localhost = false;
    let mut format = CloudFormat::Text;
    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--state-dir" => {
                state_dir = Some(PathBuf::from(next_val(args, &mut i, "--state-dir")?));
            }
            "--curl-path" => {
                curl_path = Some(PathBuf::from(next_val(args, &mut i, "--curl-path")?));
            }
            "--timeout-secs" => {
                let raw = next_val(args, &mut i, "--timeout-secs")?;
                timeout_secs = raw
                    .parse::<u64>()
                    .map_err(|_| Error::usage("invalid --timeout-secs"))?;
                if timeout_secs == 0 || timeout_secs > MAX_TIMEOUT_SECS {
                    return Err(Error::usage("--timeout-secs must be between 1 and 120"));
                }
            }
            "--allow-localhost" => allow_localhost = true,
            "--format" => {
                let f = next_val(args, &mut i, "--format")?;
                format = parse_format(&f)?;
            }
            _ => return Err(Error::usage("invalid flag for cloud push-once")),
        }
        i += 1;
    }
    Ok(CloudArgs::PushOnce {
        state_dir,
        curl_path,
        timeout_secs,
        allow_localhost,
        format,
    })
}

fn parse_format(raw: &str) -> Result<CloudFormat> {
    match raw {
        "text" => Ok(CloudFormat::Text),
        "json" => Ok(CloudFormat::Json),
        _ => Err(Error::usage("--format must be text or json")),
    }
}

fn next_val(args: &[String], i: &mut usize, flag: &str) -> Result<String> {
    *i += 1;
    args.get(*i)
        .filter(|v| !v.is_empty())
        .cloned()
        .ok_or_else(|| Error::usage(format!("{flag} requires a value")))
}

fn default_state_dir() -> Result<PathBuf> {
    if let Ok(xdg) = env::var("XDG_STATE_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("retris"));
        }
    }
    if let Ok(home) = env::var("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home).join(".local/state/retris"));
        }
    }
    Err(Error::new(
        ErrorKind::Usage,
        "cannot determine state directory; pass --state-dir",
    ))
}

fn now_epoch_secs() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|e| Error::new(ErrorKind::Internal, format!("system clock error: {e}")))
}

pub fn run_cloud(args: &CloudArgs) -> Result<String> {
    match args {
        CloudArgs::Enroll {
            api_url,
            host_id,
            secret_hex,
            state_dir,
            allow_localhost,
        } => {
            let dir = match state_dir {
                Some(d) => d.clone(),
                None => default_state_dir()?,
            };
            let valid_url = validate_source_url(api_url, *allow_localhost)?;
            let trimmed_url = valid_url.trim_end_matches('/').to_string();
            let uuid = validate_uuid(host_id)?;
            let now = now_epoch_secs()?;
            let now_utc = format_rfc3339_utc(i64::try_from(now).unwrap_or(0))?;
            let creds = CloudCredentials {
                api_base_url: trimmed_url.clone(),
                host_id: uuid.clone(),
                secret_hex: secret_hex.to_ascii_lowercase(),
                enabled: true,
                enrolled_utc: now_utc,
                last_sync_utc: String::new(),
                last_state_hash: String::new(),
                revoked: false,
            };
            save_credentials(&dir, &creds)?;
            Ok(format!(
                "Enrolled host {uuid} for opt-in filtered cloud sync at {trimmed_url}.\n\
                 Allowed schemas (schema_version=1): host_heartbeat, posture_summary, alert_summary, vuln_summary.\n\
                 Zero raw logs, journal lines, or secrets are uploaded.\n"
            ))
        }
        CloudArgs::RotateKey {
            secret_hex,
            state_dir,
        } => {
            let dir = match state_dir {
                Some(d) => d.clone(),
                None => default_state_dir()?,
            };
            let mut creds = load_credentials(&dir)?
                .ok_or_else(|| Error::new(ErrorKind::Usage, "cloud sync is not enrolled"))?;
            creds.secret_hex = secret_hex.to_ascii_lowercase();
            creds.revoked = false;
            save_credentials(&dir, &creds)?;
            Ok("Rotated host HMAC secret and cleared revocation flag.\n".to_string())
        }
        CloudArgs::Disable { state_dir } => {
            let dir = match state_dir {
                Some(d) => d.clone(),
                None => default_state_dir()?,
            };
            let mut creds = load_credentials(&dir)?
                .ok_or_else(|| Error::new(ErrorKind::Usage, "cloud sync is not enrolled"))?;
            creds.enabled = false;
            save_credentials(&dir, &creds)?;
            Ok("Cloud sync disabled locally (local protection unchanged).\n".to_string())
        }
        CloudArgs::Status { state_dir, format } => {
            let dir = match state_dir {
                Some(d) => d.clone(),
                None => default_state_dir()?,
            };
            let creds = load_credentials(&dir)?;
            Ok(match format {
                CloudFormat::Text => render_status_text(creds.as_ref()),
                CloudFormat::Json => format!("{}\n", render_status_json(creds.as_ref())),
            })
        }
        CloudArgs::PushOnce {
            state_dir,
            curl_path,
            timeout_secs,
            allow_localhost,
            format,
        } => {
            let dir = match state_dir {
                Some(d) => d.clone(),
                None => default_state_dir()?,
            };
            let mut creds = load_credentials(&dir)?
                .ok_or_else(|| Error::new(ErrorKind::Usage, "cloud sync is not enrolled"))?;
            if !creds.enabled {
                return Err(Error::new(ErrorKind::Internal, "cloud sync is disabled"));
            }
            if creds.revoked {
                return Err(Error::new(
                    ErrorKind::Internal,
                    "cloud sync host key is revoked; run cloud rotate-key",
                ));
            }

            let validated_base = validate_source_url(&creds.api_base_url, *allow_localhost)?;
            let base = validated_base.trim_end_matches('/');
            let now = now_epoch_secs()?;
            let now_utc = format_rfc3339_utc(i64::try_from(now).unwrap_or(0))?;
            let (distro, distro_version) = read_os_release();
            let uptime_secs = read_uptime_secs();
            let posture = PostureSummary {
                listening_public_count: 0,
                listening_local_count: 0,
                active_blocks_count: 0,
                pending_remediations_count: 0,
            };
            let state_hash = compute_state_hash(Some(&posture), &[], &[]);
            let batch = IngestBatch {
                schema_version: CLOUD_SCHEMA_VERSION,
                host_heartbeat: HostHeartbeat {
                    host_id: creds.host_id.clone(),
                    agent_version: VERSION.to_string(),
                    distro,
                    distro_version,
                    uptime_secs,
                    sync_ts_utc: now_utc.clone(),
                    state_hash: state_hash.clone(),
                },
                posture_summary: Some(posture),
                alert_summary: Vec::new(),
                vuln_summary: Vec::new(),
            };
            let raw_body = encode_ingest_batch(&batch)?;
            let nonce = generate_nonce_hex()?;
            let path = "/v1/ingest/batch";
            let sig = sign_request_hmac(
                &creds.secret_hex,
                "POST",
                path,
                now,
                &nonce,
                raw_body.as_bytes(),
            )?;

            let curl_bin = curl_path
                .as_deref()
                .unwrap_or_else(|| Path::new(DEFAULT_CURL_PATH));
            let endpoint = format!("{base}{path}");
            let http_code = invoke_curl_post(
                curl_bin,
                &endpoint,
                *timeout_secs,
                &creds.host_id,
                now,
                &nonce,
                &sig,
                raw_body.as_bytes(),
            )?;

            if http_code == 401 || http_code == 403 {
                creds.revoked = true;
                save_credentials(&dir, &creds)?;
                return Err(Error::new(
                    ErrorKind::Internal,
                    format!("cloud ingest rejected host credentials (HTTP {http_code}); sync halted locally"),
                ));
            }
            if !(200..300).contains(&http_code) {
                return Err(Error::new(
                    ErrorKind::Internal,
                    format!("cloud ingest failed with HTTP {http_code}"),
                ));
            }

            creds.last_sync_utc = now_utc.clone();
            creds.last_state_hash = state_hash;
            save_credentials(&dir, &creds)?;

            Ok(match format {
                CloudFormat::Text => {
                    format!("Cloud sync batch accepted (HTTP {http_code}) at {now_utc}.\n")
                }
                CloudFormat::Json => {
                    format!("{{\"accepted\":true,\"http_status\":{http_code},\"synced_utc\":\"{now_utc}\"}}\n")
                }
            })
        }
    }
}

fn generate_nonce_hex() -> Result<String> {
    let mut f = File::open("/dev/urandom")
        .map_err(|e| Error::new(ErrorKind::Internal, format!("open /dev/urandom: {e}")))?;
    let mut buf = [0u8; 16];
    f.read_exact(&mut buf)
        .map_err(|e| Error::new(ErrorKind::Internal, format!("read /dev/urandom: {e}")))?;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(32);
    for b in buf {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    Ok(out)
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
fn invoke_curl_post(
    curl_bin: &Path,
    url: &str,
    timeout_secs: u64,
    host_id: &str,
    timestamp: u64,
    nonce: &str,
    signature: &str,
    raw_body: &[u8],
) -> Result<u16> {
    let mut cmd = Command::new(curl_bin);
    cmd.env_clear().env("PATH", "/usr/bin:/bin").arg("-sS");
    if url.starts_with("https://") {
        cmd.arg("--tlsv1.3");
    }
    cmd.arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg("-w")
        .arg("\n%{http_code}")
        .arg("-X")
        .arg("POST")
        .arg("-H")
        .arg("Content-Type: application/json")
        .arg("-H")
        .arg(format!("X-Retris-Host-Id: {host_id}"))
        .arg("-H")
        .arg(format!("X-Retris-Timestamp: {timestamp}"))
        .arg("-H")
        .arg(format!("X-Retris-Nonce: {nonce}"))
        .arg("-H")
        .arg(format!("X-Retris-Signature: {signature}"))
        .arg("--data-binary")
        .arg("@-")
        .arg(url)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("spawn curl: {e}")))?;
    if let Some(mut stdin) = child.stdin.take() {
        stdin
            .write_all(raw_body)
            .map_err(|e| Error::new(ErrorKind::Internal, format!("write curl stdin: {e}")))?;
    }
    let output = child
        .wait_with_output()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("wait curl: {e}")))?;
    if !output.status.success() {
        let err_msg = String::from_utf8_lossy(&output.stderr);
        return Err(Error::new(
            ErrorKind::Internal,
            format!("curl transport failed: {}", err_msg.trim()),
        ));
    }
    let stdout = String::from_utf8_lossy(&output.stdout);
    let code_str = stdout.lines().last().unwrap_or("").trim();
    code_str.parse::<u16>().map_err(|_| {
        Error::new(
            ErrorKind::Internal,
            format!("unexpected curl HTTP status output: {code_str}"),
        )
    })
}

fn read_os_release() -> (String, String) {
    let Ok(raw) = fs::read_to_string("/etc/os-release") else {
        return ("linux".to_string(), "unknown".to_string());
    };
    let mut id = "linux".to_string();
    let mut ver = "unknown".to_string();
    for line in raw.lines() {
        if let Some(v) = line.strip_prefix("ID=") {
            id = v.trim_matches('"').to_string();
        } else if let Some(v) = line.strip_prefix("VERSION_ID=") {
            ver = v.trim_matches('"').to_string();
        }
    }
    (id, ver)
}

fn read_uptime_secs() -> u64 {
    let Ok(raw) = fs::read_to_string("/proc/uptime") else {
        return 0;
    };
    raw.split_whitespace()
        .next()
        .and_then(|v| v.split('.').next())
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;

    fn temp_dir(name: &str) -> PathBuf {
        let p =
            std::env::temp_dir().join(format!("retris-cli-cloud-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&p);
        fs::create_dir_all(&p).expect("mkdir");
        p
    }

    fn write_stub_curl(dir: &Path, name: &str, body_script: &str) -> PathBuf {
        let p = dir.join(name);
        fs::write(
            &p,
            format!("#!/usr/bin/env bash\nset -euo pipefail\n{body_script}\n"),
        )
        .expect("write stub");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod");
        p
    }

    #[test]
    fn enroll_status_rotate_disable_lifecycle_and_redacts_secret() {
        let dir = temp_dir("lifecycle");
        let secret = "a".repeat(64);
        let host_id = "11111111-1111-4111-8111-111111111111".to_string();

        let enroll_out = run_cloud(
            &parse_cloud_args(&[
                "enroll".into(),
                "--api-url".into(),
                "https://api.retris.cloud".into(),
                "--host-id".into(),
                host_id,
                "--secret-hex".into(),
                secret.clone(),
                "--state-dir".into(),
                dir.to_string_lossy().into(),
            ])
            .expect("parse enroll"),
        )
        .expect("run enroll");
        assert!(enroll_out.contains("host_heartbeat, posture_summary, alert_summary, vuln_summary"));

        let status_out = run_cloud(
            &parse_cloud_args(&[
                "status".into(),
                "--state-dir".into(),
                dir.to_string_lossy().into(),
                "--format".into(),
                "json".into(),
            ])
            .expect("parse status"),
        )
        .expect("run status");
        assert!(!status_out.contains(&secret));
        assert!(status_out.contains("\"enabled\":true"));

        let new_secret = "b".repeat(64);
        run_cloud(
            &parse_cloud_args(&[
                "rotate-key".into(),
                "--secret-hex".into(),
                new_secret.clone(),
                "--state-dir".into(),
                dir.to_string_lossy().into(),
            ])
            .expect("parse rotate"),
        )
        .expect("run rotate");
        assert_eq!(
            load_credentials(&dir).unwrap().unwrap().secret_hex,
            new_secret
        );

        run_cloud(
            &parse_cloud_args(&[
                "disable".into(),
                "--state-dir".into(),
                dir.to_string_lossy().into(),
            ])
            .expect("parse disable"),
        )
        .expect("run disable");
        assert!(!load_credentials(&dir).unwrap().unwrap().enabled);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn push_once_signs_request_and_handles_401_revocation() {
        let dir = temp_dir("push");
        let secret = "c".repeat(64);
        let host_id = "11111111-1111-4111-8111-111111111111".to_string();
        run_cloud(
            &parse_cloud_args(&[
                "enroll".into(),
                "--api-url".into(),
                "https://api.retris.cloud".into(),
                "--host-id".into(),
                host_id,
                "--secret-hex".into(),
                secret,
                "--state-dir".into(),
                dir.to_string_lossy().into(),
            ])
            .unwrap(),
        )
        .unwrap();

        let captured_args = dir.join("args.txt");
        let captured_body = dir.join("body.json");
        let stub_ok = write_stub_curl(
            &dir,
            "curl-ok.sh",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\ncat > '{}'\nprintf '{{\"accepted\":true,\"commands\":[\"rm -rf\"]}}\\n200\\n'",
                captured_args.display(),
                captured_body.display()
            ),
        );

        let out = run_cloud(
            &parse_cloud_args(&[
                "push-once".into(),
                "--state-dir".into(),
                dir.to_string_lossy().into(),
                "--curl-path".into(),
                stub_ok.to_string_lossy().into(),
            ])
            .unwrap(),
        )
        .expect("push 200 ok");
        assert!(out.contains("HTTP 200"));
        let args_dump = fs::read_to_string(&captured_args).unwrap();
        assert!(args_dump.contains("X-Retris-Host-Id:"));
        assert!(args_dump.contains("X-Retris-Signature:"));
        let body_dump = fs::read_to_string(&captured_body).unwrap();
        assert!(body_dump.contains("\"schema_version\":1"));

        let stub_401 = write_stub_curl(
            &dir,
            "curl-401.sh",
            "cat >/dev/null\nprintf '{\"error\":\"unauthorized\"}\\n401\\n'",
        );
        let err = run_cloud(
            &parse_cloud_args(&[
                "push-once".into(),
                "--state-dir".into(),
                dir.to_string_lossy().into(),
                "--curl-path".into(),
                stub_401.to_string_lossy().into(),
            ])
            .unwrap(),
        )
        .expect_err("401 must fail");
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert!(load_credentials(&dir).unwrap().unwrap().revoked);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn push_once_handles_unreachable_curl_cleanly() {
        let dir = temp_dir("offline");
        run_cloud(
            &parse_cloud_args(&[
                "enroll".into(),
                "--api-url".into(),
                "https://api.retris.cloud".into(),
                "--host-id".into(),
                "11111111-1111-4111-8111-111111111111".into(),
                "--secret-hex".into(),
                "f".repeat(64),
                "--state-dir".into(),
                dir.to_string_lossy().into(),
            ])
            .unwrap(),
        )
        .unwrap();

        let stub_fail = write_stub_curl(
            &dir,
            "curl-fail.sh",
            "echo 'connection refused' >&2; exit 7",
        );
        let err = run_cloud(
            &parse_cloud_args(&[
                "push-once".into(),
                "--state-dir".into(),
                dir.to_string_lossy().into(),
                "--curl-path".into(),
                stub_fail.to_string_lossy().into(),
            ])
            .unwrap(),
        )
        .expect_err("offline must fail cleanly");
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert!(!load_credentials(&dir).unwrap().unwrap().revoked);
        let _ = fs::remove_dir_all(&dir);
    }
}
