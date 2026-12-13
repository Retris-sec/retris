//! `retris-cli report-hardening` subcommand (TASK-027).
//!
//! Read-only, unprivileged `systemd` service hardening score report using
//! fixed-argv `/usr/bin/systemd-analyze security --no-pager --json=short`.

use std::io::Read;
use std::path::Path;
#[allow(clippy::disallowed_types)]
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

use retris_core::hardening::{
    apply_top_limit, parse_systemd_security_json, parse_systemd_security_text_single,
    render_hardening_json, render_hardening_text, validate_unit_name, MAX_HARDENING_JSON_BYTES,
};
use retris_core::{Error, Result};

/// Default absolute path to `systemd-analyze` (`PATH` is never searched).
pub const DEFAULT_SYSTEMD_ANALYZE_PATH: &str = "/usr/bin/systemd-analyze";

/// Default timeout in seconds for `systemd-analyze` execution.
pub const DEFAULT_HARDENING_TIMEOUT_SECS: u64 = 10;

/// Maximum allowed `--timeout-secs` value.
pub const MAX_HARDENING_TIMEOUT_SECS: u64 = 30;

/// Maximum stderr bytes drained from `systemd-analyze` (prevents pipe deadlock).
const MAX_HARDENING_STDERR_BYTES: u64 = 65_536;

/// Output format for `retris-cli report-hardening`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HardeningFormat {
    Text,
    Json,
}

/// Parsed arguments for `retris-cli report-hardening`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardeningArgs {
    pub unit: Option<String>,
    pub top: Option<usize>,
    pub format: HardeningFormat,
    pub systemd_analyze_path: String,
    pub timeout_secs: u64,
}

/// Parses `retris-cli report-hardening` flags in any order (each at most once).
pub fn parse_hardening_args(rest: &[String]) -> Result<HardeningArgs> {
    let mut unit: Option<String> = None;
    let mut top: Option<usize> = None;
    let mut format = HardeningFormat::Text;
    let mut systemd_analyze_path = DEFAULT_SYSTEMD_ANALYZE_PATH.to_string();
    let mut timeout_secs = DEFAULT_HARDENING_TIMEOUT_SECS;
    let mut seen = [false; 5];

    let mut i = 0;
    while i < rest.len() {
        let flag = rest[i].as_str();
        let slot = match flag {
            "--unit" => 0,
            "--top" => 1,
            "--format" => 2,
            "--systemd-analyze-path" => 3,
            "--timeout-secs" => 4,
            _ => return Err(Error::usage("invalid arguments")),
        };
        if seen[slot] || i + 1 >= rest.len() {
            return Err(Error::usage("invalid arguments"));
        }
        seen[slot] = true;
        let value = &rest[i + 1];
        match slot {
            0 => {
                validate_unit_name(value)?;
                unit = Some(value.clone());
            }
            1 => {
                let n = value
                    .parse::<usize>()
                    .map_err(|_| Error::usage("invalid top count"))?;
                if n == 0 {
                    return Err(Error::usage("invalid top count"));
                }
                top = Some(n);
            }
            2 => {
                format = match value.as_str() {
                    "text" => HardeningFormat::Text,
                    "json" => HardeningFormat::Json,
                    _ => return Err(Error::usage("invalid output format")),
                };
            }
            3 => {
                if !is_valid_abs_binary_path(value) {
                    return Err(Error::usage("invalid systemd-analyze path"));
                }
                systemd_analyze_path = value.clone();
            }
            _ => {
                let secs = value
                    .parse::<u64>()
                    .map_err(|_| Error::usage("invalid timeout seconds"))?;
                if secs == 0 || secs > MAX_HARDENING_TIMEOUT_SECS {
                    return Err(Error::usage("invalid timeout seconds"));
                }
                timeout_secs = secs;
            }
        }
        i += 2;
    }

    Ok(HardeningArgs {
        unit,
        top,
        format,
        systemd_analyze_path,
        timeout_secs,
    })
}

fn is_valid_abs_binary_path(path: &str) -> bool {
    !path.is_empty() && !path.contains('\0') && Path::new(path).is_absolute()
}

/// Runs `systemd-analyze security --no-pager --json=short` in an isolated
/// environment (`env_clear()`, fixed `PATH`) and renders the hardening report.
// Audited fixed-argv invocation of `/usr/bin/systemd-analyze` (no shell interpolation, TASK-027).
#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
pub fn run_report_hardening(args: &HardeningArgs) -> Result<String> {
    if !is_valid_abs_binary_path(&args.systemd_analyze_path) {
        return Err(Error::usage("invalid systemd-analyze path"));
    }
    if let Some(unit) = args.unit.as_deref() {
        validate_unit_name(unit)?;
    }

    let binary = Path::new(&args.systemd_analyze_path);
    if !binary.is_file() {
        return Err(Error::internal("systemd-analyze binary is unavailable"));
    }

    let single_unit = args.unit.is_some();
    let mut cmd = Command::new(binary);
    cmd.env_clear()
        .env("PATH", "/usr/bin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .arg("security")
        .arg("--no-pager");
    if single_unit {
        cmd.arg("--");
    } else {
        cmd.arg("--json=short");
    }
    if let Some(unit) = args.unit.as_deref() {
        cmd.arg(unit);
    }

    let mut child = cmd
        .spawn()
        .map_err(|_| Error::internal("failed to execute systemd-analyze"))?;

    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| Error::internal("failed to capture systemd-analyze stdout"))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| Error::internal("failed to capture systemd-analyze stderr"))?;

    // Drain stdout and stderr concurrently to avoid pipe deadlocks.
    let stdout_handle = thread::spawn(move || {
        let mut buf = Vec::new();
        let mut limited = stdout_pipe.take((MAX_HARDENING_JSON_BYTES + 1) as u64);
        let res = limited.read_to_end(&mut buf);
        res.map(|_| buf)
    });
    let stderr_handle = thread::spawn(move || {
        let mut sink = Vec::new();
        let mut limited = stderr_pipe.take(MAX_HARDENING_STDERR_BYTES);
        let _ = limited.read_to_end(&mut sink);
    });

    let deadline = Instant::now() + Duration::from_secs(args.timeout_secs);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = stdout_handle.join();
                    let _ = stderr_handle.join();
                    return Err(Error::internal("systemd-analyze timed out"));
                }
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                let _ = stdout_handle.join();
                let _ = stderr_handle.join();
                return Err(Error::internal("failed waiting for systemd-analyze"));
            }
        }
    };

    let stdout_bytes = stdout_handle
        .join()
        .map_err(|_| Error::internal("failed reading systemd-analyze output"))?
        .map_err(|_| Error::internal("failed reading systemd-analyze output"))?;
    let _ = stderr_handle.join();

    if !status.success() {
        return Err(Error::internal("systemd-analyze command failed"));
    }

    let report = if let Some(unit) = args.unit.as_deref() {
        parse_systemd_security_text_single(&stdout_bytes, unit)?
    } else {
        parse_systemd_security_json(&stdout_bytes)?
    };
    let report = match args.top {
        Some(top) => apply_top_limit(&report, top),
        None => report,
    };

    match args.format {
        HardeningFormat::Text => Ok(render_hardening_text(&report)),
        HardeningFormat::Json => render_hardening_json(&report),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use retris_core::ErrorKind;
    use std::fs::{self, File};
    use std::io::Write;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    static STUB_SEQ: AtomicU64 = AtomicU64::new(0);

    struct StubGuard {
        path: PathBuf,
    }

    impl Drop for StubGuard {
        fn drop(&mut self) {
            let _ = fs::remove_file(&self.path);
        }
    }

    fn write_stub_script(body: &str) -> StubGuard {
        let id = STUB_SEQ.fetch_add(1, Ordering::Relaxed);
        let path = std::env::temp_dir().join(format!(
            "retris-hardening-stub-{}-{id}.sh",
            std::process::id()
        ));
        let mut f = File::create(&path).expect("create stub script");
        f.write_all(body.as_bytes()).expect("write stub script");
        f.sync_all().expect("sync stub script");
        drop(f);
        let mut perms = fs::metadata(&path).expect("metadata").permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&path, perms).expect("chmod 755");
        StubGuard { path }
    }

    #[test]
    fn parses_defaults_and_all_valid_flags() {
        let defaults = parse_hardening_args(&[]).expect("empty flags");
        assert_eq!(defaults.unit, None);
        assert_eq!(defaults.top, None);
        assert_eq!(defaults.format, HardeningFormat::Text);
        assert_eq!(defaults.systemd_analyze_path, DEFAULT_SYSTEMD_ANALYZE_PATH);
        assert_eq!(defaults.timeout_secs, DEFAULT_HARDENING_TIMEOUT_SECS);

        let args = vec![
            "--format".to_string(),
            "json".to_string(),
            "--top".to_string(),
            "3".to_string(),
            "--unit".to_string(),
            "sshd.service".to_string(),
            "--systemd-analyze-path".to_string(),
            "/usr/local/bin/systemd-analyze".to_string(),
            "--timeout-secs".to_string(),
            "15".to_string(),
        ];
        let parsed = parse_hardening_args(&args).expect("all flags");
        assert_eq!(parsed.unit.as_deref(), Some("sshd.service"));
        assert_eq!(parsed.top, Some(3));
        assert_eq!(parsed.format, HardeningFormat::Json);
        assert_eq!(
            parsed.systemd_analyze_path,
            "/usr/local/bin/systemd-analyze"
        );
        assert_eq!(parsed.timeout_secs, 15);
    }

    #[test]
    fn rejects_invalid_arguments_and_unit_names() {
        for bad in [
            vec!["--unknown".to_string()],
            vec!["--top".to_string(), "0".to_string()],
            vec![
                "--top".to_string(),
                "1".to_string(),
                "--top".to_string(),
                "2".to_string(),
            ],
            vec!["--format".to_string(), "yaml".to_string()],
            vec!["--timeout-secs".to_string(), "0".to_string()],
            vec!["--timeout-secs".to_string(), "31".to_string()],
            vec![
                "--systemd-analyze-path".to_string(),
                "systemd-analyze".to_string(),
            ],
            vec!["--unit".to_string(), "-bad".to_string()],
            vec!["--unit".to_string(), "../etc/passwd".to_string()],
            vec!["--unit".to_string(), "a/b.service".to_string()],
            vec!["--unit".to_string(), "a b.service".to_string()],
            vec!["--unit".to_string(), String::new()],
        ] {
            let err = parse_hardening_args(&bad).expect_err("must reject invalid args");
            assert_eq!(err.kind(), ErrorKind::Usage, "args: {bad:?}");
        }
    }

    #[test]
    fn stub_verifies_env_clear_argv_and_text_json_parity() {
        std::env::set_var("RETRIS_HARDENING_LEAK_CHECK", "should_not_exist");
        let stub = write_stub_script(
            r#"#!/bin/sh
if [ -n "${RETRIS_HARDENING_LEAK_CHECK:-}" ]; then
  echo "env leaked" >&2
  exit 9
fi
case "$*" in
  "security --no-pager --json=short")
    printf '[{"unit":"z.service","exposure":"9.0","predicate":"UNSAFE"},{"unit":"a.service","exposure":"1.0","predicate":"OK"}]\n'
    exit 0
    ;;
  "security --no-pager -- sshd.service")
    printf 'Overall exposure level for sshd.service: 2.5 OK\n'
    exit 0
    ;;
  *)
    echo "bad argv: $*" >&2
    exit 8
    ;;
esac
"#,
        );

        let all_json = run_report_hardening(&HardeningArgs {
            unit: None,
            top: Some(1),
            format: HardeningFormat::Json,
            systemd_analyze_path: stub.path.to_string_lossy().into_owned(),
            timeout_secs: 5,
        })
        .expect("stub json run");
        assert!(all_json.contains("\"schema_version\": 1"));
        assert!(all_json.contains("\"total_units\": 2"));
        assert!(all_json.contains("\"average_score\": 50"));
        assert!(all_json.contains("\"unit\": \"z.service\""));
        assert!(!all_json.contains("\"unit\": \"a.service\""));

        let single_text = run_report_hardening(&HardeningArgs {
            unit: Some("sshd.service".to_string()),
            top: None,
            format: HardeningFormat::Text,
            systemd_analyze_path: stub.path.to_string_lossy().into_owned(),
            timeout_secs: 5,
        })
        .expect("stub text run");
        assert!(single_text.contains("total_units=1, average_score=75"));
        assert!(single_text.contains("sshd.service"));

        let single_json = run_report_hardening(&HardeningArgs {
            unit: Some("sshd.service".to_string()),
            top: None,
            format: HardeningFormat::Json,
            systemd_analyze_path: stub.path.to_string_lossy().into_owned(),
            timeout_secs: 5,
        })
        .expect("stub single json run");
        assert!(single_json.contains("\"total_units\": 1"));
        assert!(single_json.contains("\"hardening_score\": 75"));
        assert!(single_json.contains("\"predicate\": \"OK\""));
    }

    #[test]
    fn stub_nonzero_exit_and_timeout_fail_closed() {
        let failing = write_stub_script("#!/bin/sh\nexit 1\n");
        let err = run_report_hardening(&HardeningArgs {
            unit: None,
            top: None,
            format: HardeningFormat::Text,
            systemd_analyze_path: failing.path.to_string_lossy().into_owned(),
            timeout_secs: 5,
        })
        .expect_err("non-zero stub must fail");
        assert_eq!(err.kind(), ErrorKind::Internal);

        let slow = write_stub_script("#!/bin/sh\nsleep 5\n");
        let err = run_report_hardening(&HardeningArgs {
            unit: None,
            top: None,
            format: HardeningFormat::Text,
            systemd_analyze_path: slow.path.to_string_lossy().into_owned(),
            timeout_secs: 1,
        })
        .expect_err("slow stub must time out");
        assert_eq!(err.kind(), ErrorKind::Internal);
        assert_eq!(err.message(), "systemd-analyze timed out");
    }
}
