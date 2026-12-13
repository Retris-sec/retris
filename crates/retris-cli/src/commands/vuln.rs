//! Distro-aware vulnerability reporting and opt-in advisory sync subcommands (TASK-017, TASK-018, TASK-019).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::io::Read;
use std::path::{Path, PathBuf};
#[allow(clippy::disallowed_types)]
use std::process::{Command, Stdio};
use std::time::{SystemTime, UNIX_EPOCH};

use retris_core::exposure::exposure_class;
use retris_core::vuln::{
    apply_enrichment, check_os_release_fedora, correlate_exposure, evaluate_vulnerabilities,
    load_verified_cached_bundle, parse_advisory_bundle, parse_enrichment_bundle,
    parse_rpm_qa_output, parse_sha256_file_content, parse_sha256_hex, render_json,
    render_sync_json, render_sync_text, render_text, validate_source_url,
    verify_and_promote_bundle, InstalledPackage, PackageInventory, SocketExeObservation,
    CURL_USER_AGENT, DEFAULT_SYNC_TIMEOUT_SECS, MAX_ADVISORY_BUNDLE_BYTES, MAX_ENRICHMENT_BYTES,
    MAX_EXE_PATHS, MAX_RPM_QF_STDOUT_BYTES, MAX_RPM_STDOUT_BYTES, MAX_SHA256_FILE_BYTES,
    MAX_SYNC_TIMEOUT_SECS, PROD_CURL_PATH, PROD_RPM_PATH, RPM_QUERY_FORMAT,
};
use retris_core::{Error, Result};

const PROD_OS_RELEASE_PATH: &str = "/etc/os-release";
pub(crate) const MAX_OS_RELEASE_BYTES: usize = 64 * 1024;
const MAX_ADVISORY_SIZE_ARG: &str = "16777216";

/// Output format for vulnerability commands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReportFormat {
    Text,
    Json,
}

/// Source of advisory data for `report-vulnerabilities`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AdvisorySource {
    File(String),
    CacheDir(String),
}

/// Parsed arguments for `report-vulnerabilities`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReportVulnArgs {
    pub source: AdvisorySource,
    pub correlate_exposure: bool,
    pub enrichment_path: Option<String>,
    pub allow_stale: bool,
    pub format: ReportFormat,
}

/// Source of mandatory SHA-256 pin for `sync-advisories`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DigestSource {
    Inline(String),
    File(String),
}

/// Parsed arguments for `sync-advisories`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncVulnArgs {
    pub source_url: String,
    pub digest: DigestSource,
    pub cache_dir: Option<String>,
    pub timeout_secs: u64,
    pub allow_stale: bool,
    pub format: ReportFormat,
}

/// Pure argument parser for `report-vulnerabilities` (no I/O).
pub fn parse_vuln_args(args: &[String]) -> Result<ReportVulnArgs> {
    let mut advisories_path: Option<String> = None;
    let mut cache_dir: Option<String> = None;
    let mut correlate_exposure = false;
    let mut enrichment_path: Option<String> = None;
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
            "--cache-dir" => {
                if cache_dir.is_some() {
                    return Err(Error::usage("duplicate --cache-dir flag"));
                }
                i += 1;
                let val = args
                    .get(i)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::usage("--cache-dir requires a directory"))?;
                cache_dir = Some(val.clone());
            }
            "--correlate-exposure" => {
                if correlate_exposure {
                    return Err(Error::usage("duplicate --correlate-exposure flag"));
                }
                correlate_exposure = true;
            }
            "--enrichment" => {
                if enrichment_path.is_some() {
                    return Err(Error::usage("duplicate --enrichment flag"));
                }
                i += 1;
                let val = args
                    .get(i)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::usage("--enrichment requires a path"))?;
                enrichment_path = Some(val.clone());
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
                format = parse_format_value(val)?;
            }
            _ => {
                return Err(Error::usage(
                    "unexpected argument for report-vulnerabilities",
                ))
            }
        }
        i += 1;
    }

    let source = match (advisories_path, cache_dir) {
        (Some(_), Some(_)) => {
            return Err(Error::usage(
                "--advisories and --cache-dir are mutually exclusive",
            ))
        }
        (Some(p), None) => AdvisorySource::File(p),
        (None, Some(d)) => AdvisorySource::CacheDir(d),
        (None, None) => return Err(Error::usage("missing required --advisories or --cache-dir")),
    };

    Ok(ReportVulnArgs {
        source,
        correlate_exposure,
        enrichment_path,
        allow_stale,
        format,
    })
}

/// Pure argument parser for `sync-advisories` (no I/O).
pub fn parse_sync_args(args: &[String]) -> Result<SyncVulnArgs> {
    let mut source_url: Option<String> = None;
    let mut sha256: Option<String> = None;
    let mut sha256_file: Option<String> = None;
    let mut cache_dir: Option<String> = None;
    let mut timeout_secs = DEFAULT_SYNC_TIMEOUT_SECS;
    let mut seen_timeout = false;
    let mut allow_stale = false;
    let mut format = ReportFormat::Text;

    let mut i = 0usize;
    while i < args.len() {
        match args[i].as_str() {
            "--source-url" => {
                if source_url.is_some() {
                    return Err(Error::usage("duplicate --source-url flag"));
                }
                i += 1;
                let val = args
                    .get(i)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::usage("--source-url requires a URL"))?;
                source_url = Some(val.clone());
            }
            "--sha256" => {
                if sha256.is_some() {
                    return Err(Error::usage("duplicate --sha256 flag"));
                }
                i += 1;
                let val = args
                    .get(i)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::usage("--sha256 requires a 64-hex digest"))?;
                sha256 = Some(parse_sha256_hex(val)?);
            }
            "--sha256-file" => {
                if sha256_file.is_some() {
                    return Err(Error::usage("duplicate --sha256-file flag"));
                }
                i += 1;
                let val = args
                    .get(i)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::usage("--sha256-file requires a path"))?;
                sha256_file = Some(val.clone());
            }
            "--cache-dir" => {
                if cache_dir.is_some() {
                    return Err(Error::usage("duplicate --cache-dir flag"));
                }
                i += 1;
                let val = args
                    .get(i)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::usage("--cache-dir requires a directory"))?;
                cache_dir = Some(val.clone());
            }
            "--timeout-secs" => {
                if seen_timeout {
                    return Err(Error::usage("duplicate --timeout-secs flag"));
                }
                seen_timeout = true;
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::usage("--timeout-secs requires 1..=120"))?;
                let parsed: u64 = val
                    .parse()
                    .map_err(|_| Error::usage("invalid --timeout-secs integer"))?;
                if parsed == 0 || parsed > MAX_SYNC_TIMEOUT_SECS {
                    return Err(Error::usage("--timeout-secs must be in 1..=120"));
                }
                timeout_secs = parsed;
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
                format = parse_format_value(val)?;
            }
            _ => return Err(Error::usage("unexpected argument for sync-advisories")),
        }
        i += 1;
    }

    let raw_url = source_url.ok_or_else(|| Error::usage("missing required --source-url"))?;
    let validated_url = validate_source_url(&raw_url, allow_localhost_seam())?;

    let digest = match (sha256, sha256_file) {
        (Some(_), Some(_)) => {
            return Err(Error::usage(
                "--sha256 and --sha256-file are mutually exclusive",
            ))
        }
        (Some(d), None) => DigestSource::Inline(d),
        (None, Some(p)) => DigestSource::File(p),
        (None, None) => return Err(Error::usage("missing required --sha256 or --sha256-file")),
    };

    Ok(SyncVulnArgs {
        source_url: validated_url,
        digest,
        cache_dir,
        timeout_secs,
        allow_stale,
        format,
    })
}

fn parse_format_value(val: &str) -> Result<ReportFormat> {
    match val {
        "text" => Ok(ReportFormat::Text),
        "json" => Ok(ReportFormat::Json),
        _ => Err(Error::usage("unsupported --format value")),
    }
}

/// Executes `report-vulnerabilities` offline and returns the rendered stdout string.
pub fn run_report_vulnerabilities(args: &ReportVulnArgs) -> Result<String> {
    let os_release_path = resolve_os_release_path();
    let os_release_bytes = read_bounded_file(&os_release_path, MAX_OS_RELEASE_BYTES)?;
    let os_release_str = std::str::from_utf8(&os_release_bytes)
        .map_err(|_| Error::internal("os-release is not valid utf-8"))?;
    check_os_release_fedora(os_release_str)?;

    let bundle_bytes = match &args.source {
        AdvisorySource::File(path) => read_bounded_file(path, MAX_ADVISORY_BUNDLE_BYTES)?,
        AdvisorySource::CacheDir(dir) => {
            let (bytes, _meta) = load_verified_cached_bundle(Path::new(dir))?;
            bytes
        }
    };
    let bundle = parse_advisory_bundle(&bundle_bytes)?;

    let rpm_bin = resolve_rpm_bin();
    let inventory = FedoraRpmInventory { rpm_bin };
    let packages = inventory.collect()?;

    let now_secs = current_unix_secs()?;
    let mut report = evaluate_vulnerabilities(&packages, &bundle, now_secs, args.allow_stale)?;

    if args.correlate_exposure {
        let proc_root = crate::source_root();
        let socket_entries = crate::stream_socket_entries(&proc_root)?;
        let owner_res = crate::scan_owners(&proc_root, &socket_entries)?;

        let mut inode_to_entry: BTreeMap<u64, &_> = BTreeMap::new();
        for entry in &socket_entries {
            inode_to_entry.entry(entry.inode).or_insert(entry);
        }

        let mut pid_exe_cache: BTreeMap<u32, Option<(String, bool)>> = BTreeMap::new();
        let mut unique_paths: BTreeSet<String> = BTreeSet::new();
        let mut observations: Vec<SocketExeObservation> = Vec::new();

        for pair in &owner_res.pairs {
            let Some(sock) = inode_to_entry.get(&pair.inode) else {
                continue;
            };
            let exe_info = pid_exe_cache
                .entry(pair.pid)
                .or_insert_with(|| read_pid_exe(&proc_root, pair.pid))
                .clone();

            let (exe_path, exe_deleted) = match exe_info {
                Some((path, deleted)) => {
                    if unique_paths.len() < MAX_EXE_PATHS || unique_paths.contains(&path) {
                        unique_paths.insert(path.clone());
                        (Some(path), deleted)
                    } else {
                        (None, deleted)
                    }
                }
                None => (None, false),
            };

            observations.push(SocketExeObservation {
                protocol: sock.protocol,
                local_addr: sock.local.to_string(),
                local_port: sock.port,
                exposure_class: exposure_class(&sock.local),
                pid: pair.pid,
                process_comm: pair.comm.clone(),
                exe_path,
                exe_deleted,
            });
        }

        let mapper = RpmQfMapper {
            rpm_bin: resolve_rpm_qf_bin(),
        };
        let mut exe_to_packages: BTreeMap<String, Vec<InstalledPackage>> = BTreeMap::new();
        for path in unique_paths {
            let mapped = mapper.map_executable(&path)?;
            if !mapped.is_empty() {
                exe_to_packages.insert(path, mapped);
            }
        }

        correlate_exposure(
            &mut report,
            &observations,
            &exe_to_packages,
            owner_res.unknown.len(),
        );
    }

    if let Some(ref enrich_path) = args.enrichment_path {
        let bytes = read_bounded_file(enrich_path, MAX_ENRICHMENT_BYTES)?;
        let enrichment = parse_enrichment_bundle(&bytes)?;
        apply_enrichment(&mut report, &enrichment);
    }

    Ok(match args.format {
        ReportFormat::Text => render_text(&report),
        ReportFormat::Json => render_json(&report),
    })
}

/// Executes opt-in `sync-advisories` and returns the rendered stdout summary.
pub fn run_sync_advisories(args: &SyncVulnArgs) -> Result<String> {
    let expected_sha = match &args.digest {
        DigestSource::Inline(hex) => hex.clone(),
        DigestSource::File(path) => {
            let bytes = read_bounded_file(path, MAX_SHA256_FILE_BYTES)?;
            let text = std::str::from_utf8(&bytes)
                .map_err(|_| Error::internal("sha256 file is not valid utf-8"))?;
            parse_sha256_file_content(text)?
        }
    };

    let cache_dir = resolve_cache_dir(args.cache_dir.as_deref())?;
    let transport = CurlTransport {
        curl_bin: resolve_curl_bin(),
    };
    let payload = transport.fetch(&args.source_url, args.timeout_secs)?;
    let now_secs = current_unix_secs()?;

    let outcome = verify_and_promote_bundle(
        &cache_dir,
        &args.source_url,
        &expected_sha,
        &payload,
        now_secs,
        args.allow_stale,
    )?;

    Ok(match args.format {
        ReportFormat::Text => render_sync_text(&outcome),
        ReportFormat::Json => render_sync_json(&outcome),
    })
}

trait FeedTransport {
    fn fetch(&self, url: &str, timeout_secs: u64) -> Result<Vec<u8>>;
}

struct CurlTransport {
    curl_bin: String,
}

impl FeedTransport for CurlTransport {
    // Audited fixed-argv invocation of `/usr/bin/curl` (no shell interpolation, TASK-018).
    #[allow(clippy::disallowed_methods, clippy::disallowed_types)]
    fn fetch(&self, url: &str, timeout_secs: u64) -> Result<Vec<u8>> {
        let bin = Path::new(&self.curl_bin);
        if !bin.is_absolute() {
            return Err(Error::internal("curl binary path must be absolute"));
        }

        let timeout_str = timeout_secs.to_string();
        let mut child = Command::new(bin)
            .args([
                "--proto",
                "=https",
                "--tlsv1.2",
                "--max-redirs",
                "0",
                "--max-filesize",
                MAX_ADVISORY_SIZE_ARG,
                "--connect-timeout",
                &timeout_str,
                "--max-time",
                &timeout_str,
                "--fail",
                "--silent",
                "--show-error",
                "--user-agent",
                CURL_USER_AGENT,
                "--",
                url,
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .map_err(|_| Error::internal("failed to execute curl transport"))?;

        let mut stdout_buf = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            let mut limited = stdout.take((MAX_ADVISORY_BUNDLE_BYTES + 1) as u64);
            limited
                .read_to_end(&mut stdout_buf)
                .map_err(|_| Error::internal("failed to read advisory feed response"))?;
        }
        if stdout_buf.len() > MAX_ADVISORY_BUNDLE_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::internal("advisory feed response exceeds 16 MiB cap"));
        }

        let status = child
            .wait()
            .map_err(|_| Error::internal("failed waiting for curl transport"))?;
        if !status.success() {
            return Err(Error::internal("advisory feed download failed"));
        }

        Ok(stdout_buf)
    }
}

pub(crate) struct FedoraRpmInventory {
    pub(crate) rpm_bin: String,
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

fn resolve_cache_dir(explicit: Option<&str>) -> Result<PathBuf> {
    if let Some(dir) = explicit {
        return Ok(PathBuf::from(dir));
    }
    if let Ok(xdg) = std::env::var("XDG_CACHE_HOME") {
        if !xdg.is_empty() {
            return Ok(PathBuf::from(xdg).join("retris").join("advisories"));
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        if !home.is_empty() {
            return Ok(PathBuf::from(home)
                .join(".cache")
                .join("retris")
                .join("advisories"));
        }
    }
    Err(Error::internal(
        "cannot determine cache directory (set --cache-dir, XDG_CACHE_HOME, or HOME)",
    ))
}

pub(crate) fn read_bounded_file(path: &str, max_bytes: usize) -> Result<Vec<u8>> {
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

pub(crate) fn current_unix_secs() -> Result<i64> {
    let dur = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| Error::internal("system clock precedes unix epoch"))?;
    i64::try_from(dur.as_secs()).map_err(|_| Error::internal("system clock timestamp overflow"))
}

pub(crate) fn resolve_rpm_bin() -> String {
    #[cfg(debug_assertions)]
    if let Ok(val) = std::env::var("RETRIS_TEST_RPM_BIN") {
        if !val.is_empty() {
            return val;
        }
    }
    PROD_RPM_PATH.to_string()
}

pub(crate) fn resolve_rpm_qf_bin() -> String {
    #[cfg(debug_assertions)]
    if let Ok(val) = std::env::var("RETRIS_TEST_RPM_QF_BIN") {
        if !val.is_empty() {
            return val;
        }
    }
    PROD_RPM_PATH.to_string()
}

pub(crate) trait ExecutablePackageMapper {
    fn map_executable(&self, path: &str) -> Result<Vec<InstalledPackage>>;
}

pub(crate) struct RpmQfMapper {
    pub(crate) rpm_bin: String,
}

impl ExecutablePackageMapper for RpmQfMapper {
    // Audited fixed-argv invocation of `/usr/bin/rpm -qf` (no shell interpolation, TASK-019).
    #[allow(clippy::disallowed_methods, clippy::disallowed_types)]
    fn map_executable(&self, path: &str) -> Result<Vec<InstalledPackage>> {
        let bin = Path::new(&self.rpm_bin);
        if !bin.is_absolute() {
            return Err(Error::internal("rpm binary path must be absolute"));
        }

        let mut child = Command::new(bin)
            .args(["-qf", "--qf", RPM_QUERY_FORMAT, "--", path])
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::internal("failed to execute rpm -qf query"))?;

        let mut stdout_buf = Vec::new();
        if let Some(stdout) = child.stdout.take() {
            let mut limited = stdout.take((MAX_RPM_QF_STDOUT_BYTES + 1) as u64);
            limited
                .read_to_end(&mut stdout_buf)
                .map_err(|_| Error::internal("failed to read rpm -qf output"))?;
        }
        if stdout_buf.len() > MAX_RPM_QF_STDOUT_BYTES {
            let _ = child.kill();
            let _ = child.wait();
            return Err(Error::internal("rpm -qf stdout exceeds 2 MiB cap"));
        }

        let status = child
            .wait()
            .map_err(|_| Error::internal("failed waiting for rpm -qf"))?;
        if !status.success() {
            // Unowned binary (e.g. /usr/local/bin) or deleted binary missing on disk.
            return Ok(Vec::new());
        }

        let text = std::str::from_utf8(&stdout_buf)
            .map_err(|_| Error::internal("rpm -qf stdout is not valid utf-8"))?;
        parse_rpm_qa_output(text)
    }
}

pub(crate) fn read_pid_exe(proc_root: &Path, pid: u32) -> Option<(String, bool)> {
    let target = std::fs::read_link(proc_root.join(pid.to_string()).join("exe")).ok()?;
    let raw = target.to_str()?;
    let (cleaned, deleted) = match raw.strip_suffix(" (deleted)") {
        Some(prefix) => (prefix, true),
        None => (raw, false),
    };
    if !cleaned.starts_with('/') || cleaned.chars().any(|c| c.is_control()) {
        return None;
    }
    Some((cleaned.to_owned(), deleted))
}

pub(crate) fn resolve_os_release_path() -> String {
    #[cfg(debug_assertions)]
    if let Ok(val) = std::env::var("RETRIS_TEST_OS_RELEASE") {
        if !val.is_empty() {
            return val;
        }
    }
    PROD_OS_RELEASE_PATH.to_string()
}

fn resolve_curl_bin() -> String {
    #[cfg(debug_assertions)]
    if let Ok(val) = std::env::var("RETRIS_TEST_CURL_BIN") {
        if !val.is_empty() {
            return val;
        }
    }
    PROD_CURL_PATH.to_string()
}

fn allow_localhost_seam() -> bool {
    #[cfg(debug_assertions)]
    {
        std::env::var("RETRIS_TEST_ALLOW_LOCALHOST")
            .map(|v| v == "1")
            .unwrap_or(false)
    }
    #[cfg(not(debug_assertions))]
    {
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_vuln_args_accepts_valid_and_rejects_invalid() {
        let ok = parse_vuln_args(&[
            "--advisories".into(),
            "bundle.json".into(),
            "--correlate-exposure".into(),
            "--enrichment".into(),
            "enrich.json".into(),
            "--allow-stale".into(),
            "--format".into(),
            "json".into(),
        ])
        .expect("valid");
        assert_eq!(ok.source, AdvisorySource::File("bundle.json".into()));
        assert!(ok.correlate_exposure);
        assert_eq!(ok.enrichment_path.as_deref(), Some("enrich.json"));
        assert!(ok.allow_stale);
        assert_eq!(ok.format, ReportFormat::Json);

        assert!(parse_vuln_args(&[
            "--advisories".into(),
            "a.json".into(),
            "--correlate-exposure".into(),
            "--correlate-exposure".into(),
        ])
        .is_err());
        assert!(parse_vuln_args(&[
            "--advisories".into(),
            "a.json".into(),
            "--enrichment".into(),
            "e1.json".into(),
            "--enrichment".into(),
            "e2.json".into(),
        ])
        .is_err());
        assert!(parse_vuln_args(&[
            "--advisories".into(),
            "a.json".into(),
            "--enrichment".into(),
        ])
        .is_err());

        let cache = parse_vuln_args(&["--cache-dir".into(), "/tmp/cache".into()]).expect("cache");
        assert_eq!(cache.source, AdvisorySource::CacheDir("/tmp/cache".into()));

        assert!(parse_vuln_args(&[]).is_err());
        assert!(parse_vuln_args(&[
            "--advisories".into(),
            "a.json".into(),
            "--cache-dir".into(),
            "/tmp/c".into()
        ])
        .is_err());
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

    #[test]
    fn parse_sync_args_validates_flags() {
        let sha = "a".repeat(64);
        let ok = parse_sync_args(&[
            "--source-url".into(),
            "https://example.org/advisories.json".into(),
            "--sha256".into(),
            sha.clone(),
            "--timeout-secs".into(),
            "45".into(),
            "--format".into(),
            "json".into(),
        ])
        .expect("valid sync");
        assert_eq!(ok.digest, DigestSource::Inline(sha.clone()));
        assert_eq!(ok.timeout_secs, 45);
        assert_eq!(ok.format, ReportFormat::Json);

        assert!(parse_sync_args(&[]).is_err());
        assert!(parse_sync_args(&[
            "--source-url".into(),
            "http://example.org/a.json".into(),
            "--sha256".into(),
            sha.clone()
        ])
        .is_err());
        assert!(parse_sync_args(&[
            "--source-url".into(),
            "https://example.org/a.json".into(),
            "--sha256".into(),
            sha,
            "--sha256-file".into(),
            "sum.txt".into()
        ])
        .is_err());
        assert!(parse_sync_args(&[
            "--source-url".into(),
            "https://example.org/a.json".into(),
            "--sha256-file".into(),
            "sum.txt".into(),
            "--timeout-secs".into(),
            "121".into()
        ])
        .is_err());
    }
}
