#![allow(clippy::disallowed_types, clippy::disallowed_methods)]
//! Integration tests for `sync-advisories` and `report-vulnerabilities --cache-dir` (TASK-018).

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use retris_core::vuln::sha256::sha256_hex;
use retris_core::vuln::sync::{
    BUNDLE_DATA_FILE, BUNDLE_LKG_DATA_FILE, BUNDLE_LKG_META_FILE, BUNDLE_META_FILE,
};

fn retris_cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_retris-cli"))
}

fn temp_dir(name: &str) -> PathBuf {
    let dir =
        std::env::temp_dir().join(format!("retris-vuln-sync-it-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("create temp dir");
    dir
}

fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    let path = dir.join(name);
    let mut f = File::create(&path).expect("create script");
    f.write_all(body.as_bytes()).expect("write script");
    fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).expect("chmod script");
    path
}

fn write_os_release(dir: &Path, name: &str, content: &str) -> PathBuf {
    let path = dir.join(name);
    fs::write(&path, content).expect("write os-release");
    path
}

fn sample_bundle_bytes(generated_at: &str) -> Vec<u8> {
    format!(
        "{{\"schema_version\":1,\"source\":\"fedora-updateinfo-subset\",\"generated_at_utc\":\"{generated_at}\",\"distro\":\"fedora\",\"distro_version\":\"44\",\"advisories\":[{{\"advisory_id\":\"FEDORA-2026-0001\",\"cve_ids\":[\"CVE-2026-0001\"],\"severity\":\"High\",\"affected_packages\":[{{\"name\":\"xz-libs\",\"fixed_epoch\":1,\"fixed_version\":\"5.9.0\",\"fixed_release\":\"1.fc44\"}}]}}]}}"
    )
    .into_bytes()
}

fn run_cli(
    args: &[&str],
    curl_bin: Option<&Path>,
    rpm_bin: Option<&Path>,
    os_release: Option<&Path>,
    allow_localhost: bool,
) -> Output {
    let mut cmd = Command::new(retris_cli_bin());
    cmd.args(args);
    if let Some(c) = curl_bin {
        cmd.env("RETRIS_TEST_CURL_BIN", c);
    }
    if let Some(r) = rpm_bin {
        cmd.env("RETRIS_TEST_RPM_BIN", r);
    }
    if let Some(o) = os_release {
        cmd.env("RETRIS_TEST_OS_RELEASE", o);
    }
    if allow_localhost {
        cmd.env("RETRIS_TEST_ALLOW_LOCALHOST", "1");
    }
    cmd.output().expect("run retris-cli")
}

#[test]
fn sync_then_report_from_cache_and_lkg_rotation() {
    let work = temp_dir("e2e-lkg");
    let cache = work.join("cache");
    let argv_log = work.join("curl-argv.log");

    let bundle_v1 = sample_bundle_bytes("2026-12-12T00:00:00Z");
    let sha1 = sha256_hex(&bundle_v1);
    let payload_v1 = work.join("payload_v1.data");
    fs::write(&payload_v1, &bundle_v1).unwrap();

    let bundle_v2 = sample_bundle_bytes("2026-12-13T00:00:00Z");
    let sha2 = sha256_hex(&bundle_v2);
    let payload_v2 = work.join("payload_v2.data");
    fs::write(&payload_v2, &bundle_v2).unwrap();

    let curl_v1 = write_executable_script(
        &work,
        "mock-curl-v1.sh",
        &format!(
            "#!/bin/sh\nprintf '%s\\n' \"$@\" > \"{}\"\ncat \"{}\"\n",
            argv_log.display(),
            payload_v1.display()
        ),
    );
    let curl_v2 = write_executable_script(
        &work,
        "mock-curl-v2.sh",
        &format!("#!/bin/sh\ncat \"{}\"\n", payload_v2.display()),
    );
    let sum_file = work.join("v2.sha256");
    fs::write(&sum_file, format!("{sha2}  fedora44.json\n")).unwrap();

    // 1. First sync (inline --sha256)
    let out1 = run_cli(
        &[
            "sync-advisories",
            "--source-url",
            "https://example.org/fedora44.json",
            "--sha256",
            &sha1,
            "--cache-dir",
            cache.to_str().unwrap(),
            "--format",
            "json",
        ],
        Some(&curl_v1),
        None,
        None,
        false,
    );
    assert_eq!(
        out1.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out1.stderr)
    );
    let logged_argv = fs::read_to_string(&argv_log).unwrap();
    assert!(logged_argv.contains("--proto\n=https\n"));
    assert!(logged_argv.contains("--tlsv1.2\n"));
    assert!(logged_argv.contains("--max-redirs\n0\n"));
    assert!(logged_argv.contains("--max-filesize\n16777216\n"));
    assert!(!logged_argv.contains("--output"));

    assert_eq!(
        fs::symlink_metadata(&cache).unwrap().permissions().mode() & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(cache.join(BUNDLE_DATA_FILE))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );

    // 2. Second sync (--sha256-file) rotates v1 to .lkg
    let out2 = run_cli(
        &[
            "sync-advisories",
            "--source-url",
            "https://example.org/fedora44-v2.json",
            "--sha256-file",
            sum_file.to_str().unwrap(),
            "--cache-dir",
            cache.to_str().unwrap(),
        ],
        Some(&curl_v2),
        None,
        None,
        false,
    );
    assert_eq!(out2.status.code(), Some(0));
    assert!(cache.join(BUNDLE_LKG_DATA_FILE).exists());
    assert!(cache.join(BUNDLE_LKG_META_FILE).exists());
    assert_eq!(
        fs::read(cache.join(BUNDLE_LKG_DATA_FILE)).unwrap(),
        bundle_v1
    );
    assert_eq!(fs::read(cache.join(BUNDLE_DATA_FILE)).unwrap(), bundle_v2);

    // 3. Offline report-vulnerabilities --cache-dir
    let os_rel = write_os_release(&work, "os-release", "ID=fedora\nVERSION_ID=44\n");
    let rpm_mock = write_executable_script(
        &work,
        "mock-rpm.sh",
        "#!/bin/sh\nprintf 'xz-libs\\t1\\t5.8.2\\t2.fc44\\tx86_64\\txz-5.8.2-2.fc44.src.rpm\\n'\n",
    );
    let rep = run_cli(
        &[
            "report-vulnerabilities",
            "--cache-dir",
            cache.to_str().unwrap(),
            "--format",
            "json",
        ],
        None,
        Some(&rpm_mock),
        Some(&os_rel),
        false,
    );
    assert_eq!(rep.status.code(), Some(0));
    let rep_stdout = String::from_utf8_lossy(&rep.stdout);
    assert!(rep_stdout.contains("FEDORA-2026-0001"));
    assert!(rep_stdout.contains("xz-libs"));

    // 4. Tamper 1 byte -> fail closed (exit 1)
    let mut tampered = bundle_v2.clone();
    tampered[0] = b' ';
    fs::write(cache.join(BUNDLE_DATA_FILE), tampered).unwrap();
    let tampered_rep = run_cli(
        &[
            "report-vulnerabilities",
            "--cache-dir",
            cache.to_str().unwrap(),
        ],
        None,
        Some(&rpm_mock),
        Some(&os_rel),
        false,
    );
    assert_eq!(tampered_rep.status.code(), Some(1));

    let _ = fs::remove_dir_all(&work);
}

#[test]
fn digest_mismatch_oversize_and_permission_failures_preserve_cache() {
    let work = temp_dir("fail-closed");
    let cache = work.join("cache");
    let good = sample_bundle_bytes("2026-12-13T00:00:00Z");
    let good_sha = sha256_hex(&good);
    let good_file = work.join("good.data");
    fs::write(&good_file, &good).unwrap();

    let curl_good = write_executable_script(
        &work,
        "curl-good.sh",
        &format!("#!/bin/sh\ncat \"{}\"\n", good_file.display()),
    );
    let ok = run_cli(
        &[
            "sync-advisories",
            "--source-url",
            "https://example.org/good.json",
            "--sha256",
            &good_sha,
            "--cache-dir",
            cache.to_str().unwrap(),
        ],
        Some(&curl_good),
        None,
        None,
        false,
    );
    assert_eq!(ok.status.code(), Some(0));

    // Wrong sha256 fails exit 1 and leaves existing cache intact
    let bad_sha = "0".repeat(64);
    let bad_digest = run_cli(
        &[
            "sync-advisories",
            "--source-url",
            "https://example.org/good.json",
            "--sha256",
            &bad_sha,
            "--cache-dir",
            cache.to_str().unwrap(),
        ],
        Some(&curl_good),
        None,
        None,
        false,
    );
    assert_eq!(bad_digest.status.code(), Some(1));
    assert_eq!(fs::read(cache.join(BUNDLE_DATA_FILE)).unwrap(), good);

    // Oversize response > 16 MiB fails closed
    let curl_huge = write_executable_script(
        &work,
        "curl-huge.sh",
        "#!/bin/sh\ndd if=/dev/zero bs=1048576 count=17 2>/dev/null\n",
    );
    let huge = run_cli(
        &[
            "sync-advisories",
            "--source-url",
            "https://example.org/huge.json",
            "--sha256",
            &bad_sha,
            "--cache-dir",
            cache.to_str().unwrap(),
        ],
        Some(&curl_huge),
        None,
        None,
        false,
    );
    assert_eq!(huge.status.code(), Some(1));

    // Broad permissions 0644 fail closed
    fs::set_permissions(
        cache.join(BUNDLE_META_FILE),
        fs::Permissions::from_mode(0o644),
    )
    .unwrap();
    let os_rel = write_os_release(&work, "os-release", "ID=fedora\nVERSION_ID=44\n");
    let perm_fail = run_cli(
        &[
            "report-vulnerabilities",
            "--cache-dir",
            cache.to_str().unwrap(),
        ],
        None,
        None,
        Some(&os_rel),
        false,
    );
    assert_eq!(perm_fail.status.code(), Some(1));

    // Symlink cache dir fails closed
    let sym_cache = work.join("sym-cache");
    symlink(&cache, &sym_cache).unwrap();
    let sym_fail = run_cli(
        &[
            "report-vulnerabilities",
            "--cache-dir",
            sym_cache.to_str().unwrap(),
        ],
        None,
        None,
        Some(&os_rel),
        false,
    );
    assert_eq!(sym_fail.status.code(), Some(1));

    // Bad CLI args exit 2
    let usage_err = run_cli(
        &[
            "sync-advisories",
            "--source-url",
            "http://example.org/a.json",
            "--sha256",
            &good_sha,
        ],
        None,
        None,
        None,
        false,
    );
    assert_eq!(usage_err.status.code(), Some(2));

    let mutually_excl = run_cli(
        &[
            "report-vulnerabilities",
            "--advisories",
            good_file.to_str().unwrap(),
            "--cache-dir",
            cache.to_str().unwrap(),
        ],
        None,
        None,
        None,
        false,
    );
    assert_eq!(mutually_excl.status.code(), Some(2));

    let _ = fs::remove_dir_all(&work);
}
