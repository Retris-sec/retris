//! `retris-cli report-state-graph` subcommand (TASK-028).
//!
//! Deterministic Local Security State Graph over existing
//! evidence: socket/owner scan (TASK-007), RPM inventory and
//! findings (TASK-017), exact exe→RPM correlation (TASK-019).
//! Advisories are optional: without a source the graph has no
//! finding nodes and says so explicitly. Read-only, unprivileged,
//! stateless, zero network egress.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use retris_core::exposure::exposure_class;
use retris_core::state_graph::{
    build_state_graph, render_state_graph_json, render_state_graph_text, VulnEvidence,
};
use retris_core::vuln::{
    check_os_release_fedora, correlate_exposure, evaluate_vulnerabilities,
    load_verified_cached_bundle, parse_advisory_bundle, PackageInventory, SocketExeObservation,
    MAX_ADVISORY_BUNDLE_BYTES, MAX_EXE_PATHS,
};
use retris_core::{Error, Result};

use super::vuln::{
    current_unix_secs, read_bounded_file, read_pid_exe, resolve_os_release_path, resolve_rpm_bin,
    resolve_rpm_qf_bin, AdvisorySource, ExecutablePackageMapper, FedoraRpmInventory, ReportFormat,
    RpmQfMapper, MAX_OS_RELEASE_BYTES,
};

/// Parsed arguments for `report-state-graph`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StateGraphArgs {
    pub source: Option<AdvisorySource>,
    pub correlate_exposure: bool,
    pub allow_stale: bool,
    pub format: ReportFormat,
}

/// Pure argument parser for `report-state-graph` (no I/O).
pub fn parse_state_graph_args(args: &[String]) -> Result<StateGraphArgs> {
    let mut advisories_path: Option<String> = None;
    let mut cache_dir: Option<String> = None;
    let mut correlate_exposure = false;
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
            _ => return Err(Error::usage("unexpected argument for report-state-graph")),
        }
        i += 1;
    }

    let source = match (advisories_path, cache_dir) {
        (Some(_), Some(_)) => {
            return Err(Error::usage(
                "--advisories and --cache-dir are mutually exclusive",
            ))
        }
        (Some(p), None) => Some(AdvisorySource::File(p)),
        (None, Some(d)) => Some(AdvisorySource::CacheDir(d)),
        (None, None) => None,
    };

    if correlate_exposure && source.is_none() {
        return Err(Error::usage(
            "--correlate-exposure requires --advisories or --cache-dir",
        ));
    }

    Ok(StateGraphArgs {
        source,
        correlate_exposure,
        allow_stale,
        format,
    })
}

/// Executes `report-state-graph` and returns the rendered stdout string.
pub fn run_report_state_graph(args: &StateGraphArgs) -> Result<String> {
    let os_release_path = resolve_os_release_path();
    let os_release_bytes = read_bounded_file(&os_release_path, MAX_OS_RELEASE_BYTES)?;
    let os_release_str = std::str::from_utf8(&os_release_bytes)
        .map_err(|_| Error::internal("os-release is not valid utf-8"))?;
    check_os_release_fedora(os_release_str)?;

    let proc_root = crate::source_root();
    let socket_entries = crate::stream_socket_entries(&proc_root)?;
    let owner_res = crate::scan_owners(&proc_root, &socket_entries)?;

    let rpm_bin = resolve_rpm_bin();
    let inventory = FedoraRpmInventory { rpm_bin };
    let packages = inventory.collect()?;

    // Without an advisory source: socket/process/package evidence
    // only. Selective package nodes require an exact exe map, which
    // only exists on the correlated path below, so packages stay
    // out of the node set; `packages_total` still counts them.
    if args.source.is_none() {
        let graph = build_state_graph(
            &socket_entries,
            &owner_res.pairs,
            &owner_res.unknown,
            &packages,
            None,
        )?;
        return Ok(match args.format {
            ReportFormat::Text => render_state_graph_text(&graph),
            ReportFormat::Json => render_state_graph_json(&graph)?,
        });
    }

    let Some(source) = args.source.as_ref() else {
        return Err(Error::internal("missing advisory source"));
    };
    let bundle_bytes = match source {
        AdvisorySource::File(path) => read_bounded_file(path, MAX_ADVISORY_BUNDLE_BYTES)?,
        AdvisorySource::CacheDir(dir) => {
            let (bytes, _meta) = load_verified_cached_bundle(Path::new(dir))?;
            bytes
        }
    };
    let bundle = parse_advisory_bundle(&bundle_bytes)?;

    let now_secs = current_unix_secs()?;
    let mut report = evaluate_vulnerabilities(&packages, &bundle, now_secs, args.allow_stale)?;

    let mut exe_to_packages: BTreeMap<String, Vec<retris_core::vuln::InstalledPackage>> =
        BTreeMap::new();
    let mut pid_exe: BTreeMap<u32, Option<String>> = BTreeMap::new();

    if args.correlate_exposure {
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

            pid_exe.entry(pair.pid).or_insert_with(|| exe_path.clone());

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

    let ev = VulnEvidence {
        report: &report,
        exe_to_packages: &exe_to_packages,
        pid_exe: &pid_exe,
    };
    let graph = build_state_graph(
        &socket_entries,
        &owner_res.pairs,
        &owner_res.unknown,
        &packages,
        Some(&ev),
    )?;

    Ok(match args.format {
        ReportFormat::Text => render_state_graph_text(&graph),
        ReportFormat::Json => render_state_graph_json(&graph)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use retris_core::ErrorKind;

    #[test]
    fn parse_accepts_minimal_and_full_forms() {
        let minimal = parse_state_graph_args(&[]).expect("no flags ok");
        assert!(minimal.source.is_none());
        assert!(!minimal.correlate_exposure);
        assert_eq!(minimal.format, ReportFormat::Text);

        let full = parse_state_graph_args(&[
            "--advisories".into(),
            "bundle.json".into(),
            "--correlate-exposure".into(),
            "--allow-stale".into(),
            "--format".into(),
            "json".into(),
        ])
        .expect("full form ok");
        assert_eq!(
            full.source,
            Some(AdvisorySource::File("bundle.json".to_owned()))
        );
        assert!(full.correlate_exposure);
        assert!(full.allow_stale);
        assert_eq!(full.format, ReportFormat::Json);
    }

    #[test]
    fn parse_rejects_invalid_combinations_as_usage() {
        let cases: Vec<Vec<String>> = vec![
            vec![
                "--advisories".into(),
                "a.json".into(),
                "--cache-dir".into(),
                "d".into(),
            ],
            vec![
                "--advisories".into(),
                "a.json".into(),
                "--advisories".into(),
                "b.json".into(),
            ],
            vec!["--correlate-exposure".into()],
            vec!["--bogus".into()],
            vec!["--format".into(), "yaml".into()],
            vec!["--allow-stale".into(), "--allow-stale".into()],
            vec!["--advisories".into()],
        ];
        for case in cases {
            let err = parse_state_graph_args(&case).expect_err("must reject");
            assert_eq!(err.kind(), ErrorKind::Usage, "case: {case:?}");
        }
    }
}
