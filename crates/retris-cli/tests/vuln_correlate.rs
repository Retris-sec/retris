#![allow(clippy::disallowed_types, clippy::disallowed_methods)]
//! Integration tests for `report-vulnerabilities --correlate-exposure --enrichment` (TASK-019).

use std::fs::{self, File};
use std::io::Write;
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::{SystemTime, UNIX_EPOCH};

fn retris_cli_bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_retris-cli"))
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!(
        "retris-vuln-correlate-it-{name}-{}",
        std::process::id()
    ));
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

fn now_iso_utc() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs();
    // Convert unix secs to today's YYYY-MM-DDT00:00:00Z via Howard Hinnant's civil_from_days.
    let z = (secs / 86_400) as i64 + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    format!("{y:04}-{m:02}-{d:02}T00:00:00Z")
}

fn build_proc_fixture(root: &Path) {
    let net_dir = root.join("net");
    fs::create_dir_all(&net_dir).expect("proc/net");
    // Socket 1: inode 10001 on 0.0.0.0:8080 (owned by pid 101, exe /usr/bin/xz-svc (deleted))
    // Socket 2: inode 10002 on 127.0.0.1:9000 (owned by pid 102, comm=xz-libs, NO exe symlink -> EACCES-like)
    // Socket 3: inode 10003 on 127.0.0.1:9001 (unknown owner -> no fd points to it)
    let tcp_content = "\
  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 10001 1 0000000000000000 100 0 0 10 0\n\
   1: 0100007F:2328 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10002 1 0000000000000000 100 0 0 10 0\n\
   2: 0100007F:2329 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 10003 1 0000000000000000 100 0 0 10 0\n";
    fs::write(net_dir.join("tcp"), tcp_content).expect("tcp");
    fs::write(net_dir.join("tcp6"), "  sl  local_address\n").expect("tcp6");
    fs::write(net_dir.join("udp"), "  sl  local_address\n").expect("udp");
    fs::write(net_dir.join("udp6"), "  sl  local_address\n").expect("udp6");

    // PID 101: readable exe with " (deleted)"
    let p101_fd = root.join("101").join("fd");
    fs::create_dir_all(&p101_fd).expect("101/fd");
    fs::write(root.join("101").join("comm"), "xz-svc\n").expect("101/comm");
    symlink("socket:[10001]", p101_fd.join("3")).expect("101/fd/3");
    symlink("/usr/bin/xz-svc (deleted)", root.join("101").join("exe")).expect("101/exe");

    // PID 102: comm matches vulnerable package name "xz-libs", but exe is missing (simulates EACCES).
    // Must NEVER be guessed via comm!
    let p102_fd = root.join("102").join("fd");
    fs::create_dir_all(&p102_fd).expect("102/fd");
    fs::write(root.join("102").join("comm"), "xz-libs\n").expect("102/comm");
    symlink("socket:[10002]", p102_fd.join("3")).expect("102/fd/3");
}

fn run_cli(
    args: &[&str],
    proc_root: Option<&Path>,
    rpm_qa_bin: Option<&Path>,
    rpm_qf_bin: Option<&Path>,
    os_release: Option<&Path>,
) -> Output {
    let mut cmd = Command::new(retris_cli_bin());
    cmd.args(args);
    if let Some(p) = proc_root {
        cmd.env("RETRIS_TEST_PROC_ROOT", p);
    }
    if let Some(r) = rpm_qa_bin {
        cmd.env("RETRIS_TEST_RPM_BIN", r);
    }
    if let Some(q) = rpm_qf_bin {
        cmd.env("RETRIS_TEST_RPM_QF_BIN", q);
    }
    if let Some(o) = os_release {
        cmd.env("RETRIS_TEST_OS_RELEASE", o);
    }
    cmd.output().expect("run retris-cli")
}

#[test]
fn correlate_exposure_and_enrichment_end_to_end() {
    let work = temp_dir("e2e");
    let proc_root = work.join("proc");
    build_proc_fixture(&proc_root);

    let os_rel = work.join("os-release");
    fs::write(&os_rel, "ID=fedora\nVERSION_ID=44\n").expect("os-release");

    let bundle_path = work.join("advisories.json");
    let ts = now_iso_utc();
    let bundle = format!(
        "{{\"schema_version\":1,\"source\":\"fedora-updateinfo-subset\",\"generated_at_utc\":\"{ts}\",\"distro\":\"fedora\",\"distro_version\":\"44\",\"advisories\":[{{\"advisory_id\":\"FEDORA-2026-0001\",\"cve_ids\":[\"CVE-2026-1234\"],\"severity\":\"High\",\"affected_packages\":[{{\"name\":\"xz-libs\",\"source_rpm_name\":\"xz\",\"fixed_epoch\":1,\"fixed_version\":\"5.9.0\",\"fixed_release\":\"1.fc44\"}}]}}]}}"
    );
    fs::write(&bundle_path, bundle).expect("advisories");

    let enrich_path = work.join("enrichment.json");
    let enrich = format!(
        "{{\"schema_version\":1,\"source\":\"cisa-kev-epss\",\"generated_at_utc\":\"{ts}\",\"entries\":[{{\"cve_id\":\"CVE-2026-1234\",\"kev\":true,\"epss\":0.94}}]}}"
    );
    fs::write(&enrich_path, enrich).expect("enrichment");

    let rpm_qa = write_executable_script(
        &work,
        "rpm-qa.sh",
        "#!/bin/sh\nprintf 'xz-libs\\t1\\t5.8.2\\t2.fc44\\tx86_64\\txz-5.8.2-2.fc44.src.rpm\\n'\n",
    );
    let rpm_qf = write_executable_script(
        &work,
        "rpm-qf.sh",
        "#!/bin/sh\nfor arg in \"$@\"; do last=\"$arg\"; done\nif [ \"$last\" = \"/usr/bin/xz-svc\" ]; then\n  printf 'xz-libs\\t1\\t5.8.2\\t2.fc44\\tx86_64\\txz-5.8.2-2.fc44.src.rpm\\n'\n  exit 0\nfi\nexit 1\n",
    );

    let out = run_cli(
        &[
            "report-vulnerabilities",
            "--advisories",
            bundle_path.to_str().unwrap(),
            "--correlate-exposure",
            "--enrichment",
            enrich_path.to_str().unwrap(),
            "--format",
            "json",
        ],
        Some(&proc_root),
        Some(&rpm_qa),
        Some(&rpm_qf),
        Some(&os_rel),
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("\"exposure_correlation_status\":\"partial_unprivileged\""));
    assert!(stdout.contains("\"unmapped_socket_owners\":2"));
    assert!(stdout.contains("\"exposure_correlated\":true"));
    assert!(stdout.contains("\"local_binding_only\":true"));
    assert!(stdout.contains("\"local_port\":8080"));
    assert!(stdout.contains("\"pid\":101"));
    assert!(stdout.contains("\"exe_deleted\":true"));
    assert!(stdout.contains("\"match_confidence\":\"exact_executable_rpm\""));
    assert!(stdout.contains("\"kev\":true,\"epss\":0.94"));
    // PID 102 (comm=xz-libs without readable exe) must NOT appear in exposed_sockets.
    assert!(!stdout.contains("\"pid\":102"));

    // Text format output verification
    let out_text = run_cli(
        &[
            "report-vulnerabilities",
            "--advisories",
            bundle_path.to_str().unwrap(),
            "--correlate-exposure",
            "--enrichment",
            enrich_path.to_str().unwrap(),
            "--format",
            "text",
        ],
        Some(&proc_root),
        Some(&rpm_qa),
        Some(&rpm_qf),
        Some(&os_rel),
    );
    assert_eq!(out_text.status.code(), Some(0));
    let txt = String::from_utf8_lossy(&out_text.stdout);
    assert!(txt.contains("exposure_correlation=partial_unprivileged unmapped_socket_owners=2"));
    assert!(txt.contains("local_binding_only=true"));
    assert!(txt.contains("exe_deleted=true"));
    assert!(txt.contains("kev=true epss=0.9400"));

    // Usage error: duplicate --correlate-exposure -> exit 2
    let dup = run_cli(
        &[
            "report-vulnerabilities",
            "--advisories",
            bundle_path.to_str().unwrap(),
            "--correlate-exposure",
            "--correlate-exposure",
        ],
        None,
        None,
        None,
        None,
    );
    assert_eq!(dup.status.code(), Some(2));

    // Fail-closed: invalid EPSS -> exit 1
    let bad_enrich = work.join("bad_enrich.yaml");
    fs::write(
        &bad_enrich,
        format!("schema_version: 1\nsource: test\ngenerated_at_utc: '{ts}'\nentries:\n  - cve_id: CVE-2026-1234\n    kev: false\n    epss: 1.5\n"),
    )
    .expect("bad_enrich");
    let fail = run_cli(
        &[
            "report-vulnerabilities",
            "--advisories",
            bundle_path.to_str().unwrap(),
            "--enrichment",
            bad_enrich.to_str().unwrap(),
        ],
        Some(&proc_root),
        Some(&rpm_qa),
        Some(&rpm_qf),
        Some(&os_rel),
    );
    assert_eq!(fail.status.code(), Some(1));

    // Fail-closed: malformed enrichment -> exit 1
    let malformed_enrich = work.join("malformed_enrich.json");
    fs::write(&malformed_enrich, "{not valid json or yaml: [").expect("malformed");
    let fail_malformed = run_cli(
        &[
            "report-vulnerabilities",
            "--advisories",
            bundle_path.to_str().unwrap(),
            "--enrichment",
            malformed_enrich.to_str().unwrap(),
        ],
        Some(&proc_root),
        Some(&rpm_qa),
        Some(&rpm_qf),
        Some(&os_rel),
    );
    assert_eq!(fail_malformed.status.code(), Some(1));

    // Complete correlation status when all sockets map cleanly to RPM-owned executables
    let clean_proc = work.join("proc_clean");
    let clean_net = clean_proc.join("net");
    fs::create_dir_all(&clean_net).expect("clean_net");
    fs::write(
        clean_net.join("tcp"),
        "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   0: 00000000:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 10001 1 0000000000000000 100 0 0 10 0\n",
    )
    .expect("clean tcp");
    fs::write(clean_net.join("tcp6"), "  sl  local_address\n").expect("tcp6");
    fs::write(clean_net.join("udp"), "  sl  local_address\n").expect("udp");
    fs::write(clean_net.join("udp6"), "  sl  local_address\n").expect("udp6");
    let c101_fd = clean_proc.join("101").join("fd");
    fs::create_dir_all(&c101_fd).expect("c101/fd");
    fs::write(clean_proc.join("101").join("comm"), "xz-svc\n").expect("c101/comm");
    symlink("socket:[10001]", c101_fd.join("3")).expect("c101/fd/3");
    symlink("/usr/bin/xz-svc", clean_proc.join("101").join("exe")).expect("c101/exe");

    let clean_out = run_cli(
        &[
            "report-vulnerabilities",
            "--advisories",
            bundle_path.to_str().unwrap(),
            "--correlate-exposure",
            "--format",
            "json",
        ],
        Some(&clean_proc),
        Some(&rpm_qa),
        Some(&rpm_qf),
        Some(&os_rel),
    );
    assert_eq!(clean_out.status.code(), Some(0));
    let clean_stdout = String::from_utf8_lossy(&clean_out.stdout);
    assert!(clean_stdout.contains("\"exposure_correlation_status\":\"complete\""));
    assert!(clean_stdout.contains("\"unmapped_socket_owners\":0"));

    let _ = fs::remove_dir_all(&work);
}
