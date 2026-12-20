//! `retris-cli scorecard` subcommand (`TASK-030`, Gate G1-A).
//!
//! Unprivileged, read-only (except explicit `--output <path>` written
//! atomically with mode `0600` and `O_NOFOLLOW`), zero network egress,
//! zero auto-upload. Prints exact canonical UTF-8 JCS bytes for customer
//! inspection before any future upload.
//!
//! Exact flags finalized by `specs/ac15-revalidation-task-030.md`
//! (ACCEPTED 2026-12-20).

use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self, File, OpenOptions};
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

use retris_core::exposure::{exposure_class, SocketProtocol};
use retris_core::scorecard::{
    build_scorecard, generate_assessment_id, service_class_for_port, summary_exposure_class,
    AdvisorySourceKind, ExposureSummaryEntry, GenerationSource, RulesetVersion,
    ScorecardBuildInput, ScorecardMode, SummaryProtocol,
};
use retris_core::vuln::{
    correlate_exposure_with_cap, evaluate_vulnerabilities, load_verified_cached_bundle,
    parse_advisory_bundle, parse_enrichment_bundle, sha256_hex, PackageInventory,
    SocketExeObservation, MAX_ADVISORY_BUNDLE_BYTES, MAX_ENRICHMENT_BYTES, MAX_EXE_PATHS,
};
use retris_core::{Error, Result};

use super::vuln::{
    current_unix_secs, read_bounded_file, read_pid_exe, resolve_os_release_path, resolve_rpm_bin,
    resolve_rpm_qf_bin, AdvisorySource, ExecutablePackageMapper, FedoraRpmInventory, RpmQfMapper,
    MAX_OS_RELEASE_BYTES,
};

#[cfg(target_arch = "x86_64")]
const O_NOFOLLOW_FLAG: i32 = 0x20000;
#[cfg(target_arch = "aarch64")]
const O_NOFOLLOW_FLAG: i32 = 0x100000;
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const O_NOFOLLOW_FLAG: i32 = 0x20000;

/// Parsed arguments for `retris-cli scorecard`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScorecardArgs {
    pub source: AdvisorySource,
    pub ruleset: RulesetVersion,
    pub correlate_exposure: bool,
    pub enrichment_path: Option<String>,
    pub include_exposure_summary: bool,
    pub mode: ScorecardMode,
    pub allow_stale: bool,
    pub output_path: Option<String>,
}

/// Pure argument parser for `retris-cli scorecard` (no I/O).
pub fn parse_scorecard_args(args: &[String]) -> Result<ScorecardArgs> {
    let mut advisories_path: Option<String> = None;
    let mut cache_dir: Option<String> = None;
    let mut ruleset: Option<RulesetVersion> = None;
    let mut correlate_exposure = false;
    let mut enrichment_path: Option<String> = None;
    let mut include_exposure_summary = false;
    let mut mode: Option<ScorecardMode> = None;
    let mut allow_stale = false;
    let mut output_path: Option<String> = None;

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
            "--ruleset" => {
                if ruleset.is_some() {
                    return Err(Error::usage("duplicate --ruleset flag"));
                }
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::usage("--ruleset requires a ruleset version"))?;
                ruleset = Some(
                    RulesetVersion::parse(val)
                        .ok_or_else(|| Error::usage("unsupported --ruleset value"))?,
                );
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
            "--include-exposure-summary" => {
                if include_exposure_summary {
                    return Err(Error::usage("duplicate --include-exposure-summary flag"));
                }
                include_exposure_summary = true;
            }
            "--mode" => {
                if mode.is_some() {
                    return Err(Error::usage("duplicate --mode flag"));
                }
                i += 1;
                let val = args
                    .get(i)
                    .ok_or_else(|| Error::usage("--mode requires audit or diagnostic"))?;
                mode = Some(
                    ScorecardMode::parse(val)
                        .ok_or_else(|| Error::usage("unsupported --mode value"))?,
                );
            }
            "--allow-stale" => {
                if allow_stale {
                    return Err(Error::usage("duplicate --allow-stale flag"));
                }
                allow_stale = true;
            }
            "--output" => {
                if output_path.is_some() {
                    return Err(Error::usage("duplicate --output flag"));
                }
                i += 1;
                let val = args
                    .get(i)
                    .filter(|s| !s.is_empty())
                    .ok_or_else(|| Error::usage("--output requires a path"))?;
                output_path = Some(val.clone());
            }
            _ => return Err(Error::usage("unexpected argument for scorecard")),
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
        (None, None) => {
            return Err(Error::usage(
                "scorecard requires --advisories or --cache-dir",
            ))
        }
    };

    Ok(ScorecardArgs {
        source,
        ruleset: ruleset.unwrap_or(RulesetVersion::V2),
        correlate_exposure,
        enrichment_path,
        include_exposure_summary,
        mode: mode.unwrap_or(ScorecardMode::Audit),
        allow_stale,
        output_path,
    })
}

/// Executes `retris-cli scorecard`.
///
/// Returns `Some(canonical_json)` to write to stdout when `--output` is omitted,
/// or `None` after atomically writing canonical bytes to `--output` with mode `0600`.
pub fn run_scorecard(args: &ScorecardArgs) -> Result<Option<String>> {
    let os_release_path = resolve_os_release_path();
    let os_release_str = read_bounded_file(&os_release_path, MAX_OS_RELEASE_BYTES)
        .ok()
        .and_then(|b| String::from_utf8(b).ok());

    let (bundle_bytes, source_kind) = match &args.source {
        AdvisorySource::File(path) => (
            read_bounded_file(path, MAX_ADVISORY_BUNDLE_BYTES)?,
            AdvisorySourceKind::OperatorBundle,
        ),
        AdvisorySource::CacheDir(dir) => {
            let (bytes, _meta) = load_verified_cached_bundle(Path::new(dir))?;
            (bytes, AdvisorySourceKind::DistroFeed)
        }
    };
    let bundle_sha256 = Some(sha256_hex(&bundle_bytes));
    let bundle = parse_advisory_bundle(&bundle_bytes)?;

    let rpm_bin = resolve_rpm_bin();
    let inventory = FedoraRpmInventory { rpm_bin };
    let packages = inventory.collect()?;

    let now_secs = current_unix_secs()?;
    let mut report = evaluate_vulnerabilities(&packages, &bundle, now_secs, args.allow_stale)?;

    let enrichment = match &args.enrichment_path {
        Some(path) => {
            let bytes = read_bounded_file(path, MAX_ENRICHMENT_BYTES)?;
            Some(parse_enrichment_bundle(&bytes)?)
        }
        None => None,
    };

    let mut exposure_summary = None;
    if args.correlate_exposure || args.include_exposure_summary {
        let proc_root = crate::source_root();
        let socket_entries = crate::stream_socket_entries(&proc_root)?;
        let owner_res = crate::scan_owners(&proc_root, &socket_entries)?;

        let mut inode_to_entry: BTreeMap<u64, &_> = BTreeMap::new();
        for entry in &socket_entries {
            inode_to_entry.entry(entry.inode).or_insert(entry);
        }

        if args.include_exposure_summary {
            let known_inodes: BTreeSet<u64> = owner_res.pairs.iter().map(|p| p.inode).collect();
            let mut buckets: BTreeMap<(SummaryProtocol, _, _, bool), u32> = BTreeMap::new();
            for sock in &socket_entries {
                let proto = match sock.protocol {
                    SocketProtocol::Tcp => SummaryProtocol::Tcp4,
                    SocketProtocol::Tcp6 => SummaryProtocol::Tcp6,
                    SocketProtocol::Udp => SummaryProtocol::Udp4,
                    SocketProtocol::Udp6 => SummaryProtocol::Udp6,
                };
                let cls = service_class_for_port(sock.port);
                let exp = summary_exposure_class(exposure_class(&sock.local));
                let owner_known = known_inodes.contains(&sock.inode);
                let count = buckets.entry((proto, cls, exp, owner_known)).or_insert(0);
                *count = count.saturating_add(1);
            }
            exposure_summary = Some(
                buckets
                    .into_iter()
                    .map(
                        |((protocol, service_class, exposure_class, owner_known), socket_count)| {
                            ExposureSummaryEntry {
                                protocol,
                                service_class,
                                exposure_class,
                                owner_known,
                                socket_count,
                            }
                        },
                    )
                    .collect(),
            );
        }

        if args.correlate_exposure {
            let mut pid_exe_cache: BTreeMap<u32, Option<(String, bool)>> = BTreeMap::new();
            let mut unique_paths: BTreeSet<String> = BTreeSet::new();
            let mut observations: Vec<SocketExeObservation> = Vec::new();
            let mut collection_capped = false;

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
                            collection_capped = true;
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
            let mut exe_to_packages: BTreeMap<String, Vec<retris_core::vuln::InstalledPackage>> =
                BTreeMap::new();
            for path in unique_paths {
                let mapped = mapper.map_executable(&path)?;
                if !mapped.is_empty() {
                    exe_to_packages.insert(path, mapped);
                }
            }

            correlate_exposure_with_cap(
                &mut report,
                &observations,
                &exe_to_packages,
                owner_res.unknown.len(),
                collection_capped,
            );
        }
    }

    let assessment_id = generate_assessment_id()?;
    let output = build_scorecard(&ScorecardBuildInput {
        report: &report,
        ruleset_version: args.ruleset,
        mode: args.mode,
        generated_at_utc_secs: now_secs,
        assessment_id,
        generator_version: retris_core::VERSION.to_owned(),
        os_release_content: os_release_str.as_deref(),
        host_arch: std::env::consts::ARCH,
        advisory_source_kind: source_kind,
        bundle_sha256,
        enrichment: enrichment.as_ref(),
        exposure_summary,
        generation_source: GenerationSource::LocalCli,
    })?;

    if let Some(ref dest) = args.output_path {
        write_atomic_0600(Path::new(dest), output.canonical_json.as_bytes())?;
        Ok(None)
    } else {
        Ok(Some(output.canonical_json))
    }
}

/// Atomically writes `bytes` to `dest` in the same parent directory using
/// `O_CREAT | O_EXCL | O_NOFOLLOW` with mode `0600` (no world-readable window).
pub(crate) fn write_atomic_0600(dest: &Path, bytes: &[u8]) -> Result<()> {
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let file_name = dest
        .file_name()
        .ok_or_else(|| Error::usage("output path must reference a file"))?;
    let rand_suffix = generate_assessment_id()?;
    let tmp_path: PathBuf = parent.join(format!(
        ".{}.tmp-{rand_suffix}",
        file_name.to_string_lossy()
    ));

    let mut file: File = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(O_NOFOLLOW_FLAG)
        .open(&tmp_path)
        .map_err(|_| Error::internal("failed to create temporary scorecard output file"))?;

    let write_res = (|| -> std::io::Result<()> {
        file.write_all(bytes)?;
        file.sync_all()
    })();

    if write_res.is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(Error::internal("failed to write scorecard output file"));
    }
    drop(file);

    if fs::rename(&tmp_path, dest).is_err() {
        let _ = fs::remove_file(&tmp_path);
        return Err(Error::internal("failed to finalize scorecard output file"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_accepts_valid_flags_and_defaults() {
        let args = parse_scorecard_args(&["--advisories".into(), "a.json".into()]).expect("ok");
        assert_eq!(args.source, AdvisorySource::File("a.json".to_owned()));
        assert_eq!(args.ruleset, RulesetVersion::V2);
        assert_eq!(args.mode, ScorecardMode::Audit);
        assert!(!args.correlate_exposure);
        assert!(!args.include_exposure_summary);
        assert!(!args.allow_stale);
        assert!(args.output_path.is_none());

        let full = parse_scorecard_args(&[
            "--cache-dir".into(),
            "/tmp/cache".into(),
            "--ruleset".into(),
            "priority-ruleset-v1".into(),
            "--correlate-exposure".into(),
            "--enrichment".into(),
            "e.json".into(),
            "--include-exposure-summary".into(),
            "--mode".into(),
            "diagnostic".into(),
            "--allow-stale".into(),
            "--output".into(),
            "out.json".into(),
        ])
        .expect("full ok");
        assert_eq!(full.ruleset, RulesetVersion::V1);
        assert_eq!(full.mode, ScorecardMode::Diagnostic);
        assert!(full.include_exposure_summary);
        assert_eq!(full.output_path.as_deref(), Some("out.json"));
    }

    #[test]
    fn parse_rejects_invalid_and_conflicting_flags() {
        let cases: Vec<Vec<String>> = vec![
            vec![],
            vec![
                "--advisories".into(),
                "a.json".into(),
                "--cache-dir".into(),
                "d".into(),
            ],
            vec![
                "--advisories".into(),
                "a.json".into(),
                "--ruleset".into(),
                "v9".into(),
            ],
            vec![
                "--advisories".into(),
                "a.json".into(),
                "--mode".into(),
                "fast".into(),
            ],
            vec!["--advisories".into(), "a.json".into(), "--upload".into()],
            vec![
                "--advisories".into(),
                "a.json".into(),
                "--allow-stale".into(),
                "--allow-stale".into(),
            ],
        ];
        for c in cases {
            assert!(
                parse_scorecard_args(&c).is_err(),
                "expected error for {c:?}"
            );
        }
    }
}
