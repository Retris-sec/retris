//! Opt-in advisory feed URL/SSRF validation and Class A verified local cache (TASK-018).
//!
//! Enforces strict HTTPS-only URLs without redirects/queries/credentials,
//! mandatory SHA-256 verification before parsing, Class A (`0700`/`0600`)
//! owner-only permissions with `O_NOFOLLOW` + `fstat`, and atomic promotion
//! with a 2-slot last-known-good (`bundle.lkg.*`) backup.

use std::fs::{self, File, OpenOptions};
use std::io::Read;
use std::io::Write;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::vuln::advisory::{parse_advisory_bundle, parse_rfc3339_utc, AdvisoryBundle};
use crate::vuln::report::sanitise_text;
use crate::vuln::sha256::{digests_equal, parse_sha256_hex, sha256_hex};
use crate::vuln::{
    MAX_ADVISORY_BUNDLE_BYTES, MAX_FUTURE_SKEW_SECS, STALE_FAIL_SECS, STALE_WARN_SECS,
};
use crate::{Error, Result};

/// Production path to the `curl` binary used by `retris-cli sync-advisories`.
pub const PROD_CURL_PATH: &str = "/usr/bin/curl";
/// Static User-Agent carrying zero host telemetry.
pub const CURL_USER_AGENT: &str = "retris-advisory-sync/0.1.0";
/// Maximum allowed `--source-url` length in bytes.
pub const MAX_SOURCE_URL_BYTES: usize = 2048;
/// Default HTTPS sync timeout in seconds.
pub const DEFAULT_SYNC_TIMEOUT_SECS: u64 = 30;
/// Maximum allowed HTTPS sync timeout in seconds.
pub const MAX_SYNC_TIMEOUT_SECS: u64 = 120;
/// Schema version for `bundle.meta.yaml`.
pub const CACHE_META_SCHEMA_VERSION: u32 = 1;
/// Active verified advisory payload filename.
pub const BUNDLE_DATA_FILE: &str = "bundle.data";
/// Active verified advisory metadata filename.
pub const BUNDLE_META_FILE: &str = "bundle.meta.yaml";
/// Last-known-good advisory payload filename.
pub const BUNDLE_LKG_DATA_FILE: &str = "bundle.lkg.data";
/// Last-known-good advisory metadata filename.
pub const BUNDLE_LKG_META_FILE: &str = "bundle.lkg.meta.yaml";
/// Maximum bytes read from `bundle.meta.yaml`.
pub const MAX_META_FILE_BYTES: usize = 16 * 1024;
/// Maximum bytes read from `--sha256-file`.
pub const MAX_SHA256_FILE_BYTES: usize = 4096;

#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW_FLAG: i32 = 0o100_000;
#[cfg(not(target_arch = "aarch64"))]
const O_NOFOLLOW_FLAG: i32 = 0o400_000;

/// Metadata persisted alongside the verified Class A cached bundle.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CacheMetadata {
    pub schema_version: u32,
    pub sha256: String,
    pub source_url: String,
    pub fetched_at_utc: String,
    pub bundle_generated_at_utc: String,
    pub size_bytes: usize,
    pub advisory_count: usize,
}

/// Summary emitted by `retris-cli sync-advisories`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncOutcome {
    pub cache_dir: String,
    pub source_url: String,
    pub sha256: String,
    pub size_bytes: usize,
    pub advisory_count: usize,
    pub fetched_at_utc: String,
    pub bundle_generated_at_utc: String,
    pub staleness_warning: bool,
    pub lkg_updated: bool,
}

/// Validates `--source-url` against HTTPS-only and SSRF constraints.
pub fn validate_source_url(url: &str, allow_localhost: bool) -> Result<String> {
    if url.is_empty() || url.len() > MAX_SOURCE_URL_BYTES {
        return Err(Error::usage("source-url must be 1..=2048 bytes"));
    }
    if url
        .bytes()
        .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        return Err(Error::usage(
            "source-url must not contain control or whitespace characters",
        ));
    }
    if url.contains('?') || url.contains('#') {
        return Err(Error::usage(
            "source-url must not contain query strings (?) or fragments (#)",
        ));
    }
    let rest = url
        .strip_prefix("https://")
        .ok_or_else(|| Error::usage("source-url must use the https:// scheme"))?;
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty() {
        return Err(Error::usage("source-url is missing a host"));
    }
    if authority.contains('@') {
        return Err(Error::usage(
            "source-url must not contain embedded credentials (@)",
        ));
    }

    let host = extract_host(authority)?;
    if !allow_localhost && is_forbidden_host(&host) {
        return Err(Error::usage(
            "source-url host is forbidden (loopback, private, or link-local)",
        ));
    }
    Ok(url.to_string())
}

fn extract_host(authority: &str) -> Result<String> {
    if let Some(after_bracket) = authority.strip_prefix('[') {
        let end = after_bracket
            .find(']')
            .ok_or_else(|| Error::usage("malformed IPv6 host in source-url"))?;
        let host = &after_bracket[..end];
        let trailing = &after_bracket[end + 1..];
        if !trailing.is_empty() && !is_valid_port_suffix(trailing) {
            return Err(Error::usage("invalid port in source-url"));
        }
        if host.is_empty() {
            return Err(Error::usage("empty IPv6 host in source-url"));
        }
        return Ok(host.to_ascii_lowercase());
    }

    if let Some((host, port_part)) = authority.rsplit_once(':') {
        if port_part.is_empty() || !port_part.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::usage("invalid port in source-url"));
        }
        let port: u16 = port_part
            .parse()
            .map_err(|_| Error::usage("port out of range in source-url"))?;
        if port == 0 {
            return Err(Error::usage("port 0 is not allowed in source-url"));
        }
        if host.is_empty() {
            return Err(Error::usage("empty host in source-url"));
        }
        Ok(host.to_ascii_lowercase())
    } else {
        Ok(authority.to_ascii_lowercase())
    }
}

fn is_valid_port_suffix(suffix: &str) -> bool {
    let Some(port_str) = suffix.strip_prefix(':') else {
        return false;
    };
    !port_str.is_empty()
        && port_str.bytes().all(|b| b.is_ascii_digit())
        && port_str.parse::<u16>().map(|p| p > 0).unwrap_or(false)
}

fn is_forbidden_host(host: &str) -> bool {
    let trimmed = host.trim_end_matches('.');
    if trimmed == "localhost" || trimmed.ends_with(".localhost") {
        return true;
    }
    if let Ok(ip4) = trimmed.parse::<Ipv4Addr>() {
        return is_forbidden_ipv4(ip4);
    }
    if let Ok(ip6) = trimmed.parse::<Ipv6Addr>() {
        return is_forbidden_ipv6(ip6);
    }
    false
}

fn is_forbidden_ipv4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    ip.is_loopback()
        || ip.is_private()
        || ip.is_link_local()
        || ip.is_unspecified()
        || o[0] == 0
        || (o[0] == 100 && (64..=127).contains(&o[1])) // CGNAT 100.64.0.0/10
}

fn is_forbidden_ipv6(ip: Ipv6Addr) -> bool {
    if ip.is_loopback() || ip.is_unspecified() {
        return true;
    }
    if let Some(ip4) = ip.to_ipv4_mapped() {
        return is_forbidden_ipv4(ip4);
    }
    let seg0 = ip.segments()[0];
    // fc00::/7 (ULA) or fe80::/10 (link-local)
    (seg0 & 0xfe00) == 0xfc00 || (seg0 & 0xffc0) == 0xfe80
}

/// Formats a Unix UTC timestamp (`>= 0`) as `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_rfc3339_utc(unix_secs: i64) -> Result<String> {
    if unix_secs < 0 {
        return Err(Error::internal("negative unix timestamp is unsupported"));
    }
    let days = unix_secs / 86_400;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;

    // Howard Hinnant civil_from_days algorithm.
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + if m <= 2 { 1 } else { 0 };

    Ok(format!(
        "{year:04}-{m:02}-{d:02}T{hour:02}:{minute:02}:{second:02}Z"
    ))
}

/// Verifies SHA-256, schema, staleness, and atomically promotes bundle to Class A cache.
pub fn verify_and_promote_bundle(
    cache_dir: &Path,
    source_url: &str,
    expected_sha256: &str,
    bundle_bytes: &[u8],
    now_secs: i64,
    allow_stale: bool,
) -> Result<SyncOutcome> {
    if bundle_bytes.len() > MAX_ADVISORY_BUNDLE_BYTES {
        return Err(Error::internal(
            "downloaded advisory bundle exceeds 16 MiB cap",
        ));
    }
    let normalized_expected = parse_sha256_hex(expected_sha256)
        .map_err(|_| Error::internal("expected sha256 digest is invalid"))?;
    let actual_sha256 = sha256_hex(bundle_bytes);
    if !digests_equal(&actual_sha256, &normalized_expected) {
        return Err(Error::internal(
            "downloaded advisory bundle sha256 mismatch (cache unchanged)",
        ));
    }

    let bundle = parse_advisory_bundle(bundle_bytes)?;
    let staleness_warning = check_bundle_freshness(&bundle, now_secs, allow_stale)?;

    ensure_secure_cache_dir(cache_dir)?;

    let fetched_at_utc = format_rfc3339_utc(now_secs)?;
    let meta = CacheMetadata {
        schema_version: CACHE_META_SCHEMA_VERSION,
        sha256: actual_sha256.clone(),
        source_url: source_url.to_string(),
        fetched_at_utc: fetched_at_utc.clone(),
        bundle_generated_at_utc: bundle.generated_at_utc.clone(),
        size_bytes: bundle_bytes.len(),
        advisory_count: bundle.advisories.len(),
    };
    let meta_yaml = crate::yaml::to_yaml_string(&meta)
        .map_err(|_| Error::internal("failed to serialize cache metadata"))?;

    let active_data_path = cache_dir.join(BUNDLE_DATA_FILE);
    let active_meta_path = cache_dir.join(BUNDLE_META_FILE);
    let lkg_updated = rotate_active_to_lkg(cache_dir, &active_data_path, &active_meta_path)?;

    let data_tmp = write_staging_file(cache_dir, bundle_bytes)?;
    let meta_tmp = match write_staging_file(cache_dir, meta_yaml.as_bytes()) {
        Ok(path) => path,
        Err(err) => {
            let _ = fs::remove_file(&data_tmp);
            return Err(err);
        }
    };

    if let Err(err) = fs::rename(&data_tmp, &active_data_path) {
        let _ = fs::remove_file(&data_tmp);
        let _ = fs::remove_file(&meta_tmp);
        return Err(Error::internal(format!(
            "failed to promote bundle.data: {err}"
        )));
    }
    if let Err(err) = fs::rename(&meta_tmp, &active_meta_path) {
        let _ = fs::remove_file(&meta_tmp);
        return Err(Error::internal(format!(
            "failed to promote bundle.meta.yaml: {err}"
        )));
    }
    fsync_dir(cache_dir)?;

    Ok(SyncOutcome {
        cache_dir: cache_dir.to_string_lossy().into_owned(),
        source_url: source_url.to_string(),
        sha256: actual_sha256,
        size_bytes: bundle_bytes.len(),
        advisory_count: bundle.advisories.len(),
        fetched_at_utc,
        bundle_generated_at_utc: bundle.generated_at_utc,
        staleness_warning,
        lkg_updated,
    })
}

/// Loads and re-verifies `bundle.data` against `bundle.meta.yaml` from a Class A cache dir.
pub fn load_verified_cached_bundle(cache_dir: &Path) -> Result<(Vec<u8>, CacheMetadata)> {
    verify_existing_secure_dir(cache_dir)?;

    let meta_path = cache_dir.join(BUNDLE_META_FILE);
    let data_path = cache_dir.join(BUNDLE_DATA_FILE);

    let meta_bytes = open_secure_file_readonly(&meta_path, MAX_META_FILE_BYTES).map_err(|e| {
        Error::internal(format!(
            "failed to read verified cache metadata ({e}); check bundle.lkg.data or re-run sync-advisories"
        ))
    })?;
    let meta: CacheMetadata = crate::yaml::from_yaml_slice(&meta_bytes).map_err(|_| {
        Error::internal(
            "corrupted cache metadata (bundle.meta.yaml); check bundle.lkg.data or re-run sync-advisories",
        )
    })?;
    if meta.schema_version != CACHE_META_SCHEMA_VERSION {
        return Err(Error::internal("unsupported cache metadata schema_version"));
    }
    let expected_sha = parse_sha256_hex(&meta.sha256)
        .map_err(|_| Error::internal("invalid sha256 in cache metadata"))?;

    let data_bytes =
        open_secure_file_readonly(&data_path, MAX_ADVISORY_BUNDLE_BYTES).map_err(|e| {
            Error::internal(format!(
                "failed to read verified cache payload ({e}); check bundle.lkg.data or re-run sync-advisories"
            ))
        })?;
    if data_bytes.len() != meta.size_bytes {
        return Err(Error::internal(
            "cached bundle.data size mismatch; check bundle.lkg.data or re-run sync-advisories",
        ));
    }
    let actual_sha = sha256_hex(&data_bytes);
    if !digests_equal(&actual_sha, &expected_sha) {
        return Err(Error::internal(
            "cached bundle.data sha256 integrity mismatch; check bundle.lkg.data or re-run sync-advisories",
        ));
    }

    Ok((data_bytes, meta))
}

fn check_bundle_freshness(
    bundle: &AdvisoryBundle,
    now_secs: i64,
    allow_stale: bool,
) -> Result<bool> {
    let generated_secs = parse_rfc3339_utc(&bundle.generated_at_utc)?;
    if generated_secs > now_secs + MAX_FUTURE_SKEW_SECS {
        return Err(Error::internal(
            "advisory bundle generated_at_utc is too far in the future",
        ));
    }
    let age_secs = now_secs.saturating_sub(generated_secs);
    if age_secs > STALE_FAIL_SECS && !allow_stale {
        return Err(Error::internal(
            "advisory bundle is unverified_stale (> 30 days old); pass --allow-stale to override",
        ));
    }
    Ok(age_secs > STALE_WARN_SECS)
}

fn rotate_active_to_lkg(
    cache_dir: &Path,
    active_data_path: &Path,
    active_meta_path: &Path,
) -> Result<bool> {
    if !active_data_path.exists() || !active_meta_path.exists() {
        return Ok(false);
    }
    let prev_data = open_secure_file_readonly(active_data_path, MAX_ADVISORY_BUNDLE_BYTES)?;
    let prev_meta = open_secure_file_readonly(active_meta_path, MAX_META_FILE_BYTES)?;

    let lkg_data_tmp = write_staging_file(cache_dir, &prev_data)?;
    let lkg_meta_tmp = match write_staging_file(cache_dir, &prev_meta) {
        Ok(p) => p,
        Err(e) => {
            let _ = fs::remove_file(&lkg_data_tmp);
            return Err(e);
        }
    };

    let lkg_data_path = cache_dir.join(BUNDLE_LKG_DATA_FILE);
    let lkg_meta_path = cache_dir.join(BUNDLE_LKG_META_FILE);
    if let Err(err) = fs::rename(&lkg_data_tmp, &lkg_data_path) {
        let _ = fs::remove_file(&lkg_data_tmp);
        let _ = fs::remove_file(&lkg_meta_tmp);
        return Err(Error::internal(format!(
            "failed to promote bundle.lkg.data: {err}"
        )));
    }
    if let Err(err) = fs::rename(&lkg_meta_tmp, &lkg_meta_path) {
        let _ = fs::remove_file(&lkg_meta_tmp);
        return Err(Error::internal(format!(
            "failed to promote bundle.lkg.meta.yaml: {err}"
        )));
    }
    fsync_dir(cache_dir)?;
    Ok(true)
}

fn ensure_secure_cache_dir(dir: &Path) -> Result<()> {
    match fs::symlink_metadata(dir) {
        Ok(_) => verify_existing_secure_dir(dir),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)
                .map_err(|e| Error::internal(format!("failed to create cache dir: {e}")))?;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o700))
                .map_err(|e| Error::internal(format!("failed to chmod cache dir 0700: {e}")))?;
            verify_existing_secure_dir(dir)
        }
        Err(err) => Err(Error::internal(format!(
            "failed to inspect cache dir: {err}"
        ))),
    }
}

fn verify_existing_secure_dir(dir: &Path) -> Result<()> {
    let meta = fs::symlink_metadata(dir)
        .map_err(|e| Error::internal(format!("cache directory unavailable: {e}")))?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return Err(Error::internal(
            "cache directory must be a real directory (symlinks rejected)",
        ));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(Error::internal(format!(
            "cache directory permissions {mode:04o} violate Class A (must not grant group/other access)"
        )));
    }
    Ok(())
}

/// Reads an existing Class A file using `O_NOFOLLOW` + `fstat` and bounded `take()`.
pub fn open_secure_file_readonly(path: &Path, max_bytes: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW_FLAG)
        .open(path)
        .map_err(|e| Error::internal(format!("failed to open {}: {e}", path.display())))?;
    let meta = file
        .metadata()
        .map_err(|e| Error::internal(format!("failed to stat {}: {e}", path.display())))?;
    if !meta.is_file() {
        return Err(Error::internal("cache path is not a regular file"));
    }
    let mode = meta.permissions().mode() & 0o777;
    if (mode & 0o077) != 0 {
        return Err(Error::internal(format!(
            "cache file {} permissions {mode:04o} violate Class A (must be 0600)",
            path.display()
        )));
    }
    let mut buf = Vec::new();
    let mut limited = file.take((max_bytes + 1) as u64);
    limited
        .read_to_end(&mut buf)
        .map_err(|e| Error::internal(format!("failed to read {}: {e}", path.display())))?;
    if buf.len() > max_bytes {
        return Err(Error::internal("cache file exceeds maximum allowed size"));
    }
    Ok(buf)
}

fn write_staging_file(dir: &Path, bytes: &[u8]) -> Result<PathBuf> {
    let pid = std::process::id();
    for attempt in 0u32..16 {
        let tmp_path = dir.join(format!(".tmp.{pid}.{attempt}"));
        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(O_NOFOLLOW_FLAG)
            .open(&tmp_path)
        {
            Ok(mut file) => {
                if let Err(err) = file.write_all(bytes).and_then(|()| file.sync_all()) {
                    let _ = fs::remove_file(&tmp_path);
                    return Err(Error::internal(format!(
                        "failed to write staging file: {err}"
                    )));
                }
                return Ok(tmp_path);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => {
                return Err(Error::internal(format!(
                    "failed to create staging file: {e}"
                )));
            }
        }
    }
    Err(Error::internal(
        "exhausted staging filename attempts in cache directory",
    ))
}

fn fsync_dir(dir: &Path) -> Result<()> {
    let dir_file = File::open(dir)
        .map_err(|e| Error::internal(format!("failed to open cache dir for fsync: {e}")))?;
    dir_file
        .sync_all()
        .map_err(|e| Error::internal(format!("failed to fsync cache dir: {e}")))
}

/// Renders human-readable output for `sync-advisories`.
pub fn render_sync_text(outcome: &SyncOutcome) -> String {
    format!(
        "Retris Advisory Feed Sync (verified local cache)\n\
         cache_dir: {}\n\
         source_url: {}\n\
         sha256: {}\n\
         size_bytes: {}\n\
         advisory_count: {}\n\
         fetched_at_utc: {}\n\
         bundle_generated_at_utc: {}\n\
         staleness_warning: {}\n\
         lkg_updated: {}\n",
        sanitise_text(&outcome.cache_dir),
        sanitise_text(&outcome.source_url),
        outcome.sha256,
        outcome.size_bytes,
        outcome.advisory_count,
        sanitise_text(&outcome.fetched_at_utc),
        sanitise_text(&outcome.bundle_generated_at_utc),
        outcome.staleness_warning,
        outcome.lkg_updated,
    )
}

/// Renders JSON output for `sync-advisories` (zero extra dependencies).
pub fn render_sync_json(outcome: &SyncOutcome) -> String {
    format!(
        "{{\"cache_dir\":\"{}\",\"source_url\":\"{}\",\"sha256\":\"{}\",\"size_bytes\":{},\"advisory_count\":{},\"fetched_at_utc\":\"{}\",\"bundle_generated_at_utc\":\"{}\",\"staleness_warning\":{},\"lkg_updated\":{}}}\n",
        json_escape(&outcome.cache_dir),
        json_escape(&outcome.source_url),
        outcome.sha256,
        outcome.size_bytes,
        outcome.advisory_count,
        json_escape(&outcome.fetched_at_utc),
        json_escape(&outcome.bundle_generated_at_utc),
        outcome.staleness_warning,
        outcome.lkg_updated,
    )
}

fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn sample_bundle_json(generated_at: &str) -> Vec<u8> {
        format!(
            "{{\"schema_version\":1,\"source\":\"fedora-updateinfo-subset\",\"generated_at_utc\":\"{generated_at}\",\"distro\":\"fedora\",\"distro_version\":\"44\",\"advisories\":[{{\"advisory_id\":\"FEDORA-2026-0001\",\"cve_ids\":[\"CVE-2026-0001\"],\"severity\":\"High\",\"affected_packages\":[{{\"name\":\"xz-libs\",\"fixed_epoch\":1,\"fixed_version\":\"5.9.0\",\"fixed_release\":\"1.fc44\"}}]}}]}}"
        )
        .into_bytes()
    }

    fn temp_cache_dir(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("retris-sync-test-{tag}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        dir
    }

    #[test]
    fn reads_legacy_serde_yaml_metadata_and_roundtrips_with_new_parser() {
        let legacy = br#"schema_version: 1
sha256: a8783685f54e3736a98d8bb3abed45fcb0d075e8a93f03bfed51a790faf2e254
source_url: https://example.invalid/synthetic.json
fetched_at_utc: 2026-12-13T00:00:00Z
bundle_generated_at_utc: 2026-12-12T00:00:00Z
size_bytes: 316
advisory_count: 1
"#;
        let expected = CacheMetadata {
            schema_version: 1,
            sha256: "a8783685f54e3736a98d8bb3abed45fcb0d075e8a93f03bfed51a790faf2e254".into(),
            source_url: "https://example.invalid/synthetic.json".into(),
            fetched_at_utc: "2026-12-13T00:00:00Z".into(),
            bundle_generated_at_utc: "2026-12-12T00:00:00Z".into(),
            size_bytes: 316,
            advisory_count: 1,
        };
        let parsed: CacheMetadata = crate::yaml::from_yaml_slice(legacy).unwrap();
        assert_eq!(parsed, expected);
        let serialized = crate::yaml::to_yaml_string(&parsed).unwrap();
        let reread: CacheMetadata = crate::yaml::from_yaml_slice(serialized.as_bytes()).unwrap();
        assert_eq!(reread, expected);
    }

    #[test]
    fn url_validation_rejects_ssrf_queries_and_non_https() {
        assert!(validate_source_url("https://example.org/advisories/fedora44.json", false).is_ok());
        assert!(validate_source_url("http://example.org/bundle.json", false).is_err());
        assert!(validate_source_url("file:///etc/passwd", false).is_err());
        assert!(validate_source_url("https://user:pass@example.org/b.json", false).is_err());
        assert!(validate_source_url("https://example.org/b.json?token=abc", false).is_err());
        assert!(validate_source_url("https://example.org/b.json#frag", false).is_err());
        assert!(validate_source_url("https://localhost/b.json", false).is_err());
        assert!(validate_source_url("https://127.0.0.1/b.json", false).is_err());
        assert!(validate_source_url("https://10.0.0.5/b.json", false).is_err());
        assert!(validate_source_url("https://172.16.0.1/b.json", false).is_err());
        assert!(validate_source_url("https://192.168.1.1/b.json", false).is_err());
        assert!(validate_source_url("https://169.254.169.254/latest", false).is_err());
        assert!(validate_source_url("https://[::1]/b.json", false).is_err());
        assert!(validate_source_url("https://[fe80::1]/b.json", false).is_err());
        assert!(validate_source_url("https://[fc00::1]/b.json", false).is_err());
        assert!(validate_source_url("https://127.0.0.1:8443/b.json", true).is_ok());
    }

    #[test]
    fn format_rfc3339_roundtrips_with_parser() {
        let ts = 1_797_120_000i64; // 2026-12-13T00:00:00Z
        let formatted = format_rfc3339_utc(ts).unwrap();
        assert_eq!(formatted, "2026-12-13T00:00:00Z");
        assert_eq!(parse_rfc3339_utc(&formatted).unwrap(), ts);
    }

    #[test]
    fn promote_lkg_rotation_and_tamper_detection() {
        let dir = temp_cache_dir("promote-lkg");
        let now = 1_797_120_000i64;
        let b1 = sample_bundle_json("2026-12-12T00:00:00Z");
        let sha1 = sha256_hex(&b1);

        let out1 =
            verify_and_promote_bundle(&dir, "https://example.org/b1.json", &sha1, &b1, now, false)
                .unwrap();
        assert!(!out1.lkg_updated);
        assert_eq!(
            fs::symlink_metadata(&dir).unwrap().permissions().mode() & 0o777,
            0o700
        );
        assert_eq!(
            fs::symlink_metadata(dir.join(BUNDLE_DATA_FILE))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o600
        );

        let b2 = sample_bundle_json("2026-12-13T00:00:00Z");
        let sha2 = sha256_hex(&b2);
        let out2 = verify_and_promote_bundle(
            &dir,
            "https://example.org/b2.json",
            &sha2,
            &b2,
            now + 60,
            false,
        )
        .unwrap();
        assert!(out2.lkg_updated);
        assert!(dir.join(BUNDLE_LKG_DATA_FILE).exists());
        assert!(dir.join(BUNDLE_LKG_META_FILE).exists());

        let (loaded, meta) = load_verified_cached_bundle(&dir).unwrap();
        assert_eq!(loaded, b2);
        assert_eq!(meta.sha256, sha2);

        // Tamper 1 byte -> fail closed
        let mut tampered = b2.clone();
        tampered[0] = b' ';
        fs::write(dir.join(BUNDLE_DATA_FILE), &tampered).unwrap();
        assert!(load_verified_cached_bundle(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn class_a_rejects_broad_permissions_and_symlinks() {
        let dir = temp_cache_dir("perms-symlink");
        let b1 = sample_bundle_json("2026-12-12T00:00:00Z");
        let sha1 = sha256_hex(&b1);
        verify_and_promote_bundle(
            &dir,
            "https://example.org/b1.json",
            &sha1,
            &b1,
            1_797_120_000,
            false,
        )
        .unwrap();

        // 0644 on bundle.data violates 0o077 mask
        fs::set_permissions(
            dir.join(BUNDLE_DATA_FILE),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert!(load_verified_cached_bundle(&dir).is_err());

        // Symlink bundle.data fails O_NOFOLLOW
        fs::remove_file(dir.join(BUNDLE_DATA_FILE)).unwrap();
        symlink(dir.join(BUNDLE_LKG_DATA_FILE), dir.join(BUNDLE_DATA_FILE)).unwrap();
        assert!(load_verified_cached_bundle(&dir).is_err());

        let _ = fs::remove_dir_all(&dir);
    }
}
