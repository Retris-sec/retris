//! Shared fixed-argv `/usr/bin/curl` transport and host metadata helpers (TASK-023 / TASK-026).

use std::fs::{self, File};
use std::io::{Read, Write};
use std::path::Path;
#[allow(clippy::disallowed_types)]
use std::process::{Command, Stdio};

use crate::{Error, ErrorKind, Result};

/// Default absolute `curl` path; `PATH` is never consulted.
pub const DEFAULT_CURL_PATH: &str = "/usr/bin/curl";

/// Generate a 16-byte random hex nonce from `/dev/urandom`.
pub fn generate_nonce_hex() -> Result<String> {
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

/// Invoke fixed-argv `curl` with `env_clear()`, `--tlsv1.3` for HTTPS, and `X-Retris-*` headers.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
pub fn invoke_curl_post(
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

/// Maximum response body accepted by [`invoke_curl_get`] (TASK-039: 16 KiB).
const MAX_CURL_GET_BYTES: u64 = 16_384;
/// Extra headroom for trailing `\n<http_code>` written by curl `-w`.
const CURL_GET_STATUS_OVERHEAD: u64 = 64;

/// Response from [`invoke_curl_get`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CurlGetResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

/// Invoke fixed-argv `curl` GET with `env_clear()`, `--tlsv1.3` for HTTPS, no `-L`,
/// `--max-filesize 16384`, bounded stdout read (chunked-safe), and `X-Retris-*` HMAC headers.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
pub fn invoke_curl_get(
    curl_bin: &Path,
    url: &str,
    timeout_secs: u64,
    host_id: &str,
    timestamp: u64,
    nonce: &str,
    signature: &str,
) -> Result<CurlGetResponse> {
    let mut cmd = Command::new(curl_bin);
    cmd.env_clear().env("PATH", "/usr/bin:/bin").arg("-sS");
    if url.starts_with("https://") {
        cmd.arg("--tlsv1.3");
    }
    // Never pass -L (redirects prohibited).
    cmd.arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg("--max-filesize")
        .arg(MAX_CURL_GET_BYTES.to_string())
        .arg("-w")
        .arg("\n%{http_code}")
        .arg("-X")
        .arg("GET")
        .arg("-H")
        .arg(format!("X-Retris-Host-Id: {host_id}"))
        .arg("-H")
        .arg(format!("X-Retris-Timestamp: {timestamp}"))
        .arg("-H")
        .arg(format!("X-Retris-Nonce: {nonce}"))
        .arg("-H")
        .arg(format!("X-Retris-Signature: {signature}"))
        .arg(url)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    let mut child = cmd
        .spawn()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("spawn curl: {e}")))?;

    let mut raw = Vec::new();
    let cap = MAX_CURL_GET_BYTES + CURL_GET_STATUS_OVERHEAD;
    if let Some(stdout) = child.stdout.take() {
        let mut limited = stdout.take(cap + 1);
        limited
            .read_to_end(&mut raw)
            .map_err(|e| Error::new(ErrorKind::Internal, format!("read curl stdout: {e}")))?;
    }

    if (raw.len() as u64) > cap {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Error::new(ErrorKind::Internal, "bundle_too_large"));
    }

    let status = child
        .wait()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("wait curl: {e}")))?;
    if !status.success() {
        if status.code() == Some(63) {
            return Err(Error::new(ErrorKind::Internal, "bundle_too_large"));
        }
        return Err(Error::new(
            ErrorKind::Internal,
            format!(
                "curl transport failed: exit {}",
                status.code().unwrap_or(-1)
            ),
        ));
    }

    // Split strictly on final `\n` written by `-w "\n%{http_code}"`, preserving raw body bytes.
    let raw_str = std::str::from_utf8(&raw)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid utf8 response"))?;
    let (body_part, code_part) = raw_str
        .rsplit_once('\n')
        .ok_or_else(|| Error::new(ErrorKind::Internal, "unexpected curl output framing"))?;
    let http_status = code_part
        .trim()
        .parse::<u16>()
        .map_err(|_| Error::new(ErrorKind::Internal, "unexpected curl HTTP status"))?;

    if body_part.len() as u64 > MAX_CURL_GET_BYTES {
        return Err(Error::new(ErrorKind::Internal, "bundle_too_large"));
    }

    Ok(CurlGetResponse {
        status: http_status,
        body: body_part.as_bytes().to_vec(),
    })
}

/// Invoke fixed-argv `curl` POST with `env_clear()`, `--tlsv1.3` for HTTPS, no `-L`,
/// `--max-filesize 16384`, `stderr(null)`, stdin closed before bounded stdout read, and `X-Retris-*` HMAC headers.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
pub fn invoke_curl_post_bounded(
    curl_bin: &Path,
    url: &str,
    timeout_secs: u64,
    host_id: &str,
    timestamp: u64,
    nonce: &str,
    signature: &str,
    raw_body: &[u8],
) -> Result<CurlGetResponse> {
    let mut cmd = Command::new(curl_bin);
    cmd.env_clear().env("PATH", "/usr/bin:/bin").arg("-sS");
    if url.starts_with("https://") {
        cmd.arg("--tlsv1.3");
    }
    // Never pass -L (redirects prohibited).
    cmd.arg("--max-time")
        .arg(timeout_secs.to_string())
        .arg("--max-filesize")
        .arg(MAX_CURL_GET_BYTES.to_string())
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
        .stderr(Stdio::null());

    let mut child = cmd
        .spawn()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("spawn curl: {e}")))?;

    if let Some(mut stdin) = child.stdin.take() {
        if let Err(e) = stdin.write_all(raw_body) {
            drop(stdin);
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::new(
                ErrorKind::Internal,
                format!("write curl stdin: {e}"),
            ));
        }
        // Explicitly drop stdin (EOF) before reading stdout so curl completes without pipe deadlock.
        drop(stdin);
    }

    let mut raw = Vec::new();
    let cap = MAX_CURL_GET_BYTES + CURL_GET_STATUS_OVERHEAD;
    if let Some(stdout) = child.stdout.take() {
        let mut limited = stdout.take(cap + 1);
        if let Err(e) = limited.read_to_end(&mut raw) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::new(
                ErrorKind::Internal,
                format!("read curl stdout: {e}"),
            ));
        }
    }

    if (raw.len() as u64) > cap {
        let _ = child.kill();
        let _ = child.wait();
        return Err(Error::new(ErrorKind::Internal, "bundle_too_large"));
    }

    let status = child
        .wait()
        .map_err(|e| Error::new(ErrorKind::Internal, format!("wait curl: {e}")))?;
    if !status.success() {
        if status.code() == Some(63) {
            return Err(Error::new(ErrorKind::Internal, "bundle_too_large"));
        }
        return Err(Error::new(
            ErrorKind::Internal,
            format!(
                "curl transport failed: exit {}",
                status.code().unwrap_or(-1)
            ),
        ));
    }

    let raw_str = std::str::from_utf8(&raw)
        .map_err(|_| Error::new(ErrorKind::Internal, "invalid utf8 response"))?;
    let (body_part, code_part) = raw_str
        .rsplit_once('\n')
        .ok_or_else(|| Error::new(ErrorKind::Internal, "unexpected curl output framing"))?;
    let http_status = code_part
        .trim()
        .parse::<u16>()
        .map_err(|_| Error::new(ErrorKind::Internal, "unexpected curl HTTP status"))?;

    if body_part.len() as u64 > MAX_CURL_GET_BYTES {
        return Err(Error::new(ErrorKind::Internal, "bundle_too_large"));
    }

    Ok(CurlGetResponse {
        status: http_status,
        body: body_part.as_bytes().to_vec(),
    })
}

/// Read `(ID, VERSION_ID)` from `/etc/os-release`, falling back to `("linux", "unknown")`.
pub fn read_os_release() -> (String, String) {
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

/// Read integer host uptime in seconds from `/proc/uptime`.
pub fn read_uptime_secs() -> u64 {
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

    fn write_stub(dir: &Path, name: &str, script: &str) -> std::path::PathBuf {
        let p = dir.join(name);
        fs::write(&p, format!("#!/bin/sh\n{script}\n")).expect("write stub");
        fs::set_permissions(&p, fs::Permissions::from_mode(0o755)).expect("chmod");
        p
    }

    #[test]
    fn invoke_curl_post_bounded_handles_200_409_no_l_exit63_and_overflow() {
        let dir = std::env::temp_dir().join(format!("retris-curl-post-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");

        let args_log = dir.join("args.txt");
        let stub_ok = write_stub(
            &dir,
            "ok.sh",
            &format!(
                "printf '%s\\n' \"$@\" > '{}'\ncat >/dev/null\nprintf '{{\"accepted\":true}}\\n200'",
                args_log.display()
            ),
        );
        let r200 = invoke_curl_post_bounded(
            &stub_ok,
            "https://127.0.0.1:8443/v1/agent/remote-ops/11111111-1111-4111-8111-111111111111/report",
            5,
            "44444444-4444-4444-8444-444444444444",
            1_797_940_800,
            &"0".repeat(32),
            &"a".repeat(64),
            br#"{"status":"verified"}"#,
        )
        .expect("200 ok");
        assert_eq!(r200.status, 200);
        let dumped_args = fs::read_to_string(&args_log).unwrap();
        assert!(dumped_args.lines().any(|l| l == "--max-filesize"));
        assert!(dumped_args.lines().any(|l| l == "--tlsv1.3"));
        assert!(!dumped_args.lines().any(|l| l == "-L" || l == "--location"));

        let stub_409 = write_stub(
            &dir,
            "409.sh",
            "cat >/dev/null\nprintf '{\"error\":\"conflict\"}\\n409'",
        );
        let r409 = invoke_curl_post_bounded(
            &stub_409,
            "http://127.0.0.1:8443/r",
            5,
            "h",
            1,
            &"0".repeat(32),
            &"a".repeat(64),
            b"{}",
        )
        .expect("409 parsed");
        assert_eq!(r409.status, 409);

        let stub_63 = write_stub(&dir, "63.sh", "cat >/dev/null\nexit 63");
        let e63 = invoke_curl_post_bounded(
            &stub_63,
            "http://127.0.0.1:8443/r",
            5,
            "h",
            1,
            &"0".repeat(32),
            &"a".repeat(64),
            b"{}",
        )
        .expect_err("exit 63");
        assert_eq!(e63.message(), "bundle_too_large");

        let big = "x".repeat(20_000);
        let stub_big = write_stub(
            &dir,
            "big.sh",
            &format!("cat >/dev/null\nprintf '{big}\\n200'"),
        );
        let ebig = invoke_curl_post_bounded(
            &stub_big,
            "http://127.0.0.1:8443/r",
            5,
            "h",
            1,
            &"0".repeat(32),
            &"a".repeat(64),
            b"{}",
        )
        .expect_err("overflow");
        assert_eq!(ebig.message(), "bundle_too_large");

        // Large stdin body (~128 KiB) must not deadlock when stdout is written after stdin closes.
        let large_body = vec![b'a'; 131_072];
        let stub_large_in = write_stub(&dir, "in.sh", "wc -c >/dev/null\nprintf 'ok\\n200'");
        let r_large = invoke_curl_post_bounded(
            &stub_large_in,
            "http://127.0.0.1:8443/r",
            5,
            "h",
            1,
            &"0".repeat(32),
            &"a".repeat(64),
            &large_body,
        )
        .expect("large stdin ok");
        assert_eq!(r_large.status, 200);

        let _ = fs::remove_dir_all(&dir);
    }
}
