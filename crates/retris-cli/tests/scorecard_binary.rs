//! Compiled-binary subprocess tests for `retris-cli scorecard` (`TASK-030` AC13).
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use retris_core::scorecard::{
    validate_canonical_scorecard, EvidenceCompleteness, HostDistro, ScorecardMode,
    ValidationOptions, FORBIDDEN_FIELDS,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "retris-task030-cli-{}-{label}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn write_fake_rpm(dir: &std::path::Path, count: usize) -> PathBuf {
    let script = dir.join("fake-rpm.sh");
    let mut f = File::create(&script).expect("create fake rpm");
    writeln!(f, "#!/bin/sh").expect("shebang");
    for i in 0..count {
        writeln!(
            f,
            "printf 'pkg-{i:04}\\t0\\t1.0.0\\t1.fc44\\tx86_64\\tpkg-{i:04}-1.0.0-1.fc44.src.rpm\\n'"
        )
        .expect("line");
    }
    let mut perms = fs::metadata(&script).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).expect("chmod");
    script
}

fn write_bundle(dir: &std::path::Path, count: usize, generated_at: &str) -> PathBuf {
    let p = dir.join("bundle.json");
    let mut out = String::from(
        "{\"schema_version\":1,\"source\":\"fedora-updateinfo-subset\",\"generated_at_utc\":\"",
    );
    out.push_str(generated_at);
    out.push_str("\",\"distro\":\"fedora\",\"distro_version\":\"44\",\"advisories\":[");
    for i in 0..count {
        if i > 0 {
            out.push(',');
        }
        let sev = if i == 0 { "Critical" } else { "Low" };
        let cve_num = 1000 + i;
        out.push_str(&format!(
            "{{\"advisory_id\":\"FEDORA-2026-{i:04}\",\"cve_ids\":[\"CVE-2026-{cve_num:04}\"],\"severity\":\"{sev}\",\"affected_packages\":[{{\"name\":\"pkg-{i:04}\",\"fixed_epoch\":0,\"fixed_version\":\"1.0.1\",\"fixed_release\":\"1.fc44\"}}]}}"
        ));
    }
    out.push_str("]}");
    fs::write(&p, out.as_bytes()).expect("write bundle");
    p
}

fn write_os_release(dir: &std::path::Path, content: &str) -> PathBuf {
    let p = dir.join("os-release");
    fs::write(&p, content).expect("write os-release");
    p
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_retris-cli")
}

#[test]
fn scorecard_stdout_canonical_no_forbidden_fields_and_atomic_0600_output() {
    let dir = temp_dir("ok");
    let rpm = write_fake_rpm(&dir, 2);
    let os_rel = write_os_release(&dir, "ID=fedora\nVERSION_ID=44\n");
    let bundle = write_bundle(&dir, 2, "2026-12-20T00:00:00Z");

    // 1. Stdout canonical bytes (no trailing newline)
    let out = Command::new(cli_bin())
        .args([
            "scorecard",
            "--advisories",
            bundle.to_str().expect("utf8"),
            "--ruleset",
            "priority-ruleset-v2",
            "--allow-stale",
        ])
        .env("RETRIS_TEST_RPM_BIN", &rpm)
        .env("RETRIS_TEST_OS_RELEASE", &os_rel)
        .output()
        .expect("run stdout");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let opts = ValidationOptions {
        mode: ScorecardMode::Audit,
        support_v2: true,
        now_utc_secs: None,
        allow_stale: true,
        check_evidence_age: false,
        trusted_manifest_sha256: None,
    };
    let validated =
        validate_canonical_scorecard(&out.stdout, &opts).expect("valid canonical output");
    assert_eq!(validated.scorecard.findings.len(), 2);
    let text = String::from_utf8_lossy(&out.stdout);
    for forbidden in FORBIDDEN_FIELDS {
        assert!(
            !text.contains(&format!("\"{forbidden}\":")),
            "forbidden field leaked: {forbidden}"
        );
    }

    // 2. --output writes exact canonical bytes with mode 0600
    let out_file = dir.join("scorecard.json");
    let out2 = Command::new(cli_bin())
        .args([
            "scorecard",
            "--advisories",
            bundle.to_str().expect("utf8"),
            "--ruleset",
            "priority-ruleset-v1",
            "--allow-stale",
            "--output",
            out_file.to_str().expect("utf8"),
        ])
        .env("RETRIS_TEST_RPM_BIN", &rpm)
        .env("RETRIS_TEST_OS_RELEASE", &os_rel)
        .output()
        .expect("run file");
    assert_eq!(out2.status.code(), Some(0));
    assert!(out2.stdout.is_empty());
    let mode = fs::metadata(&out_file).expect("meta").permissions().mode() & 0o777;
    assert_eq!(mode, 0o600, "output file must be mode 0600");
    let file_bytes = fs::read(&out_file).expect("read out");
    validate_canonical_scorecard(&file_bytes, &opts).expect("valid file output");

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scorecard_audit_hard_fails_and_diagnostic_truncates_over_500() {
    let dir = temp_dir("trunc");
    let rpm = write_fake_rpm(&dir, 505);
    let os_rel = write_os_release(&dir, "ID=fedora\nVERSION_ID=44\n");
    let bundle = write_bundle(&dir, 505, "2026-12-20T00:00:00Z");

    let audit = Command::new(cli_bin())
        .args([
            "scorecard",
            "--advisories",
            bundle.to_str().expect("utf8"),
            "--mode",
            "audit",
            "--allow-stale",
        ])
        .env("RETRIS_TEST_RPM_BIN", &rpm)
        .env("RETRIS_TEST_OS_RELEASE", &os_rel)
        .output()
        .expect("run audit");
    assert_ne!(audit.status.code(), Some(0));
    assert!(audit.stdout.is_empty());

    let diag = Command::new(cli_bin())
        .args([
            "scorecard",
            "--advisories",
            bundle.to_str().expect("utf8"),
            "--mode",
            "diagnostic",
            "--allow-stale",
        ])
        .env("RETRIS_TEST_RPM_BIN", &rpm)
        .env("RETRIS_TEST_OS_RELEASE", &os_rel)
        .output()
        .expect("run diagnostic");
    assert_eq!(
        diag.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&diag.stderr)
    );
    let opts = ValidationOptions {
        mode: ScorecardMode::Diagnostic,
        support_v2: true,
        now_utc_secs: None,
        allow_stale: true,
        check_evidence_age: false,
        trusted_manifest_sha256: None,
    };
    let validated = validate_canonical_scorecard(&diag.stdout, &opts).expect("valid diagnostic");
    assert!(validated.scorecard.completeness.findings_truncated);
    assert_eq!(validated.scorecard.completeness.findings_total, 505);
    assert!(validated.scorecard.findings.len() <= 500);

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn scorecard_usage_errors_exit_2_without_value_echo() {
    let secret = "secret-value-should-not-echo";
    let cases = vec![
        vec!["scorecard"],
        vec!["scorecard", "--advisories", "a.json", "--cache-dir", "d"],
        vec!["scorecard", "--advisories", "a.json", "--ruleset", secret],
        vec!["scorecard", "--advisories", "a.json", "--upload"],
    ];
    for args in cases {
        let out = Command::new(cli_bin()).args(args).output().expect("run");
        assert_eq!(out.status.code(), Some(2));
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            !stderr.contains(secret),
            "stderr leaked secret value: {stderr}"
        );
    }
}

#[test]
fn scorecard_distro_mismatch_emits_unknown_and_incomplete_per_d029_06() {
    let dir = temp_dir("mismatch");
    let rpm = write_fake_rpm(&dir, 1);
    let os_rel = write_os_release(&dir, "ID=ubuntu\nVERSION_ID=\"24.04\"\n");
    let bundle = write_bundle(&dir, 1, "2026-12-20T00:00:00Z");

    let out = Command::new(cli_bin())
        .args([
            "scorecard",
            "--advisories",
            bundle.to_str().expect("utf8"),
            "--allow-stale",
        ])
        .env("RETRIS_TEST_RPM_BIN", &rpm)
        .env("RETRIS_TEST_OS_RELEASE", &os_rel)
        .output()
        .expect("run mismatch");
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let opts = ValidationOptions {
        mode: ScorecardMode::Audit,
        support_v2: true,
        now_utc_secs: None,
        allow_stale: true,
        check_evidence_age: false,
        trusted_manifest_sha256: None,
    };
    let validated = validate_canonical_scorecard(&out.stdout, &opts).expect("valid mismatch");
    assert_eq!(validated.scorecard.host_context.distro, HostDistro::Unknown);
    assert_eq!(validated.scorecard.host_context.distro_version, "unknown");
    assert_eq!(
        validated.evidence_completeness,
        EvidenceCompleteness::Incomplete
    );

    let _ = fs::remove_dir_all(&dir);
}
