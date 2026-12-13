//! Offline distro-aware vulnerability report subcommand (TASK-017).

use std::fs::File;
use std::io::Read;
use std::path::Path;
#[allow(clippy::disallowed_types)]
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use retris_core::vuln::{
    check_os_release_fedora, evaluate_vulnerabilities, parse_advisory_bundle, parse_rpm_qa_output,
    render_json, render_text, InstalledPackage, PackageInventory, MAX_ADVISORY_BUNDLE_BYTES,
    MAX_RPM_STDOUT_BYTES, PROD_RPM_PATH, RPM_QUERY_FORMAT,
};
use retris_core::{Error, Result};

const PROD_OS_RELEASE_PATH: &str = "/etc/os-release";
const MAX_OS_RELEASE_BYTES: usize = 64 * 1024;

/// Output format for `report-vulnerabilities`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Text,
    Json,
}

/// Parsed arguments for `report-vulnerabilities`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportVulnArgs {
    pub advisories_path: String,
    pub allow_stale: bool,
    pub format: ReportFormat,
}

/// Pure argument parser for `report-vulnerabilities` (no I/O).
pub fn parse_vuln_args(args: &[String]) -> Result<ReportVulnArgs> {
    let mut advisories_path: Option<String> = None;
    let mut allow_stale = false;
    let mut format = ReportFormat::Text;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--advisories" => {
                if advisories_path.is_some() {
                    return Err(Error::usage("duplicate --advisories flag"));
                }
                i += 1;
                let val = args
                    .get(i)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::usage("--advisories requires a path"))?;
                advisories_path = Some(val.clone());
            }
            "--allow-stale" => {
                if allow_stale {
                    return Err(Error::usage("duplicate --allow-stale flag"));
                }
                allow_stale = true;
            }
            "--format" => {
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::usage("--format requires text or json"))?;
                format = match val.as_str() {
                    "text" => ReportFormat::Text,
                    "json" => ReportFormat::Json,
                    _ => return Err(Error::usage("unsupported --format value")),
                };
            }
            _ => {
                return Err(Error::usage(
                    "unexpected argument for report-vulnerabilities",
                ))
            }
        }
        i += 1;
    }

    let path = advisories_path.ok_or_else(|| Error::usage("missing required --advisories"))?;
    Ok(ReportVulnArgs {
        advisories_path: path,
        allow_stale,
        format,
    })
}

/// Executes `report-vulnerabilities` and returns the rendered stdout string.
pub fn run_report_vulnerabilities(args: &ReportVulnArgs) -> Result<String> {
    let os_release_path = resolve_os_release_path();
    let os_release_bytes = read_bounded_file(&os_release_path, MAX_OS_RELEASE_BYTES)?;
    let os_release_str = std::str::from_utf8(&os_release_bytes)
        .map_err(|_| Error::internal("os-release is not valid utf-8"))?;
    check_os_release_fedora(os_release_str)?;

    let bundle_bytes = read_bounded_file(&args.advisories_path, MAX_ADVISORY_BUNDLE_BYTES)?;
    let bundle = parse_advisory_bundle(&bundle_bytes)?;

    let rpm_bin = resolve_rpm_bin();
    let inventory = FedoraRpmInventory { rpm_bin };
    let packages = inventory.collect()?;

    let now_secs = current_unix_secs()?;
    let report = evaluate_vulnerabilities(&packages, &bundle, now_secs, args.allow_stale)?;

    Ok(match args.format {
        ReportFormat::Text => render_text(&report),
        ReportFormat::Json => render_json(&report),
    })
}

struct FedoraRpmInventory {
    rpm_bin: String,
}

impl PackageInventory for FedoraRpmInventory {
    // Audited fixed-argv invocation of `/usr/bin/rpm -qa` (no shell interpolation, TASK-017).
    #[allow(clippy::disallowed_methods, clippy::disallowed_types)]
    fn collect(&self) -> Result<Vec<InstalledPackage>> {
        let bin = Path::new(&self.rpm_bin);
        if !bin.is_absolute() {
            return Err(Error::internal("rpm binary path must be absolute"));
        }

        let mut child = Command::new(bin)
            .args(["-qa", "--qf", RPM_QUERY_FORMAT])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Error::internal("failed to execute rpm package query"))?;

        let mut stdout_buf = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            let mut limited = stdout.take((MAX_RPM_STDOUT_BYTES + 1) as u64);
            limited
                .read_to_end(&mut stdout_buf)
                .map_err(|_| Error::internal("failed to read rpm package query output"))?;
        }
        if stdout_buf.len() > MAX_RPM_STDOUT_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::internal("rpm package query output exceeds byte cap"));
        }

        let status = child
            .wait()
            .map_err(|_| Error::internal("failed waiting for rpm package query"))?;
        if !status.success() {
            return Err(Error::internal("rpm package query exited with failure"));
        }

        let text = std::str::from_utf8(&stdout_buf)
            .map_err(|_| Error::internal("rpm package query output is not valid utf-8"))?;
        parse_rpm_qa_output(text)
    }
}

fn read_bounded_file(path: &str, max_bytes: usize) -> Result<Vec<u8>> {
    let file = File::open(path).map_err(|_| Error::internal("failed to open input file"))?;
    let mut buf = Vec::new();
    let mut limited = file.take((max_bytes + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|_| Error::internal("failed to read input file"))?;
    if buf.len() > max_bytes {
        return Err(Error::internal("input file exceeds size limit"));
    }
    Ok(buf)
}

fn current_unix_secs() -> Result<i64> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::internal("system clock precedes unix epoch"))?;
    i64::try_from(dur.as_secs()).map_err(|_| Error::internal("system clock timestamp overflow"))
}

fn resolve_rpm_bin() -> String {
    #[cfg(debug_assertions)]
    if let Ok(val) = std::env::var("RETRIS_TEST_RPM_BIN") {
        if !val.is_empty() {
            return val;
        }
    }
    PROD_RPM_PATH.to_string()
}

fn resolve_os_release_path() -> String {
    #[cfg(debug_assertions)]
    if let Ok(val) = std::env::var("RETRIS_TEST_OS_RELEASE") {
        if !val.is_empty() {
            return val;
        }
    }
    PROD_OS_RELEASE_PATH.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_vuln_args_accepts_valid_and_rejects_invalid() {
        let ok = parse_vuln_args(&[
            "--advisories".into(),
            "bundle.json".into(),
            "--allow-stale".into(),
            "--format".into(),
            "json".into(),
        ])
        .expect("valid");
        assert_eq!(ok.advisories_path, "bundle.json");
        assert!(ok.allow_stale);
        assert_eq!(ok.format, ReportFormat::Json);

        assert!(parse_vuln_args(&[]).is_err());
        assert!(
            parse_vuln_args(&["--advisories".into(), "a.json".into(), "--bad".into()]).is_err()
        );
        assert!(parse_vuln_args(&[
            "--advisories".into(),
            "a.json".into(),
            "--format".into(),
            "xml".into()
        ])
        .is_err());
    }
}
