//! Integration tests for `retris-cli report-vulnerabilities` (TASK-017).
#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn temp_dir(label: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "retris-task017-test-{}-{label}-{n}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn write_fake_rpm(dir: &std::path::Path) -> PathBuf {
    let script = dir.join("fake-rpm.sh");
    let mut f = File::create(&script).expect("create fake rpm");
    writeln!(
        f,
        "#!/bin/sh\nprintf 'xz-libs\\t1\\t5.8.2\\t2.fc44\\tx86_64\\txz-5.8.2-2.fc44.src.rpm\\ngpg-pubkey\\t0\\t36f612dcf27f7d1a48a835e4dbfcf71c6d9f90a6\\t6786af3b\\t(none)\\t(none)\\n'"
    )
    .expect("write");
    let mut perms = fs::metadata(&script).expect("meta").permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).expect("chmod");
    script
}

fn write_os_release(dir: &std::path::Path, filename: &str, content: &str) -> PathBuf {
    let p = dir.join(filename);
    fs::write(&p, content).expect("write os-release");
    p
}

fn cli_bin() -> &'static str {
    env!("CARGO_BIN_EXE_retris-cli")
}

#[test]
fn report_vulnerabilities_json_and_text_exit_0() {
    let dir = temp_dir("ok");
    let rpm = write_fake_rpm(&dir);
    let os_rel = write_os_release(&dir, "os-release-fedora", "ID=fedora\nVERSION_ID=44\n");
    let bundle_path = dir.join("adv.json");
    fs::write(
        &bundle_path,
        r#"{
          "schema_version": 1,
          "source": "fedora-updateinfo-subset",
          "generated_at_utc": "2026-12-13T00:00:00Z",
          "distro": "fedora",
          "distro_version": "44",
          "advisories": [
            {
              "advisory_id": "FEDORA-2026-0001",
              "cve_ids": ["CVE-2026-1234"],
              "severity": "High",
              "affected_packages": [
                {
                  "name": "xz-libs",
                  "fixed_epoch": 1,
                  "fixed_version": "5.8.3",
                  "fixed_release": "1.fc44"
                }
              ]
            }
          ]
        }"#,
    )
    .expect("write bundle");

    let out = Command::new(cli_bin())
        .args([
            "report-vulnerabilities",
            "--advisories",
            bundle_path.to_str().expect("utf8"),
            "--format",
            "json",
        ])
        .env("RETRIS_TEST_RPM_BIN", &rpm)
        .env("RETRIS_TEST_OS_RELEASE", &os_rel)
        .output()
        .expect("run");
    assert_eq!(out.status.code(), Some(0));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"advisory_id\":\"FEDORA-2026-0001\""));
    assert!(stdout.contains("\"confidence\":\"exact_distro_evr\""));

    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn report_vulnerabilities_fails_closed_on_stale_and_non_fedora_and_usage() {
    let dir = temp_dir("fail");
    let rpm = write_fake_rpm(&dir);
    let fedora_rel = write_os_release(&dir, "os-release-fedora", "ID=fedora\nVERSION_ID=44\n");
    let ubuntu_rel = write_os_release(
        &dir,
        "os-release-ubuntu",
        "ID=ubuntu\nVERSION_ID=\"24.04\"\n",
    );
    let stale_bundle = dir.join("stale.json");
    fs::write(
        &stale_bundle,
        r#"{
          "schema_version": 1,
          "source": "fedora-updateinfo-subset",
          "generated_at_utc": "2020-01-01T00:00:00Z",
          "distro": "fedora",
          "distro_version": "44",
          "advisories": []
        }"#,
    )
    .expect("write stale");

    // Stale > 30d without --allow-stale -> exit 1
    let out_stale = Command::new(cli_bin())
        .args([
            "report-vulnerabilities",
            "--advisories",
            stale_bundle.to_str().expect("utf8"),
        ])
        .env("RETRIS_TEST_RPM_BIN", &rpm)
        .env("RETRIS_TEST_OS_RELEASE", &fedora_rel)
        .output()
        .expect("run");
    assert_eq!(out_stale.status.code(), Some(1));

    // Stale with --allow-stale -> exit 0
    let out_override = Command::new(cli_bin())
        .args([
            "report-vulnerabilities",
            "--advisories",
            stale_bundle.to_str().expect("utf8"),
            "--allow-stale",
        ])
        .env("RETRIS_TEST_RPM_BIN", &rpm)
        .env("RETRIS_TEST_OS_RELEASE", &fedora_rel)
        .output()
        .expect("run");
    assert_eq!(out_override.status.code(), Some(0));

    // Non-Fedora -> exit 1
    let out_ubuntu = Command::new(cli_bin())
        .args([
            "report-vulnerabilities",
            "--advisories",
            stale_bundle.to_str().expect("utf8"),
            "--allow-stale",
        ])
        .env("RETRIS_TEST_RPM_BIN", &rpm)
        .env("RETRIS_TEST_OS_RELEASE", &ubuntu_rel)
        .output()
        .expect("run");
    assert_eq!(out_ubuntu.status.code(), Some(1));

    // Missing --advisories -> exit 2
    let out_usage = Command::new(cli_bin())
        .args(["report-vulnerabilities"])
        .output()
        .expect("run");
    assert_eq!(out_usage.status.code(), Some(2));

    let _ = fs::remove_dir_all(&dir);
}
