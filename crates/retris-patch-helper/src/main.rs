//! `retris-patch-helper` — single-shot, non-daemonized privileged executor
//! for fixed-argv `/usr/bin/dnf5` (TASK-020, D-020-01, privilege-model §9.3).
//!
//! Usage (never via a shell; every argument is re-validated here):
//!   retris-patch-helper dry-run <pkg>...
//!   retris-patch-helper upgrade <pkg>...      (prints `tx_id=<n>`)
//!   retris-patch-helper undo <tx_id>
//!   retris-patch-helper needs-restarting      (prints `reboot_required=0|1`)
//!
//! Exit codes: 0 ok, 1 operation failed, 2 invalid usage / not permitted.
//! The environment is cleared; nothing from the caller is inherited.

use std::io::Read;
use std::process::ExitCode;

use retris_core::{is_protected, validate_package_name, MAX_PATCH_PACKAGES};

const DNF5: &str = "/usr/bin/dnf5";
const FIXED_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";
const MAX_CAPTURE: usize = 1 << 20;

fn dnf5_path() -> String {
    #[cfg(debug_assertions)]
    if let Ok(p) = std::env::var("RETRIS_TEST_DNF5_PATH") {
        return p;
    }
    DNF5.to_string()
}

/// Effective uid from `/proc/self/status` (no libc dependency).
fn effective_uid() -> Option<u32> {
    let s = std::fs::read_to_string("/proc/self/status").ok()?;
    let line = s.lines().find(|l| l.starts_with("Uid:"))?;
    line.split_whitespace().nth(2)?.parse().ok()
}

fn permitted() -> bool {
    #[cfg(debug_assertions)]
    if std::env::var("RETRIS_TEST_ALLOW_NONROOT").as_deref() == Ok("1") {
        return true;
    }
    effective_uid() == Some(0)
}

fn validated_packages(args: &[String]) -> Option<Vec<String>> {
    if args.is_empty() || args.len() > MAX_PATCH_PACKAGES {
        return None;
    }
    for a in args {
        if validate_package_name(a).is_err() || is_protected(a) {
            return None;
        }
    }
    Some(args.to_vec())
}

struct Run {
    code: Option<i32>,
    out: String,
}

#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
fn run_dnf5(argv: &[&str]) -> Option<Run> {
    use std::process::{Command, Stdio};
    let path = dnf5_path();
    if !std::path::Path::new(&path).exists() {
        return None; // platform gate: fail closed when dnf5 is absent
    }
    let mut child = Command::new(&path)
        .args(argv)
        .env_clear()
        .env("PATH", FIXED_PATH)
        .env("LC_ALL", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .ok()?;
    let mut so = child.stdout.take()?;
    let mut se = child.stderr.take()?;
    let t_err = std::thread::spawn(move || {
        let mut b = Vec::new();
        let _ = se.by_ref().take(MAX_CAPTURE as u64).read_to_end(&mut b);
        b
    });
    let mut out = Vec::new();
    let _ = so.by_ref().take(MAX_CAPTURE as u64).read_to_end(&mut out);
    let status = child.wait().ok()?;
    let mut err = t_err.join().ok()?;
    out.append(&mut err);
    Some(Run {
        code: status.code(),
        out: String::from_utf8_lossy(&out).into_owned(),
    })
}

/// `--assumeno` makes dnf5 exit 1 with "Operation aborted" after a
/// successful resolution; resolution failures carry other markers.
fn dry_run_ok(r: &Run) -> bool {
    match r.code {
        Some(0) => true,
        Some(1) => {
            r.out.contains("Operation aborted")
                && !r.out.contains("No match for argument")
                && !r.out.contains("Problem")
                && !r.out.contains("Failed")
        }
        _ => false,
    }
}

/// Highest numeric transaction id in `dnf5 history list` output.
fn parse_max_tx_id(out: &str) -> Option<u64> {
    out.lines()
        .filter_map(|l| l.split_whitespace().next()?.parse::<u64>().ok())
        .max()
}

/// Returns `post` only when it represents a strictly newer transaction than `pre`.
fn new_tx_id(pre: u64, post: Option<u64>) -> Option<u64> {
    post.filter(|&id| id > pre)
}

fn run(args: &[String]) -> u8 {
    if !permitted() {
        return 2;
    }
    let Some(mode) = args.first().map(String::as_str) else {
        return 2;
    };
    let rest = &args[1..];
    match mode {
        "dry-run" | "upgrade" => {
            let Some(pkgs) = validated_packages(rest) else {
                return 2;
            };
            let mut argv: Vec<&str> = vec!["upgrade"];
            argv.push(if mode == "upgrade" {
                "-y"
            } else {
                "--assumeno"
            });
            argv.extend(pkgs.iter().map(String::as_str));
            let pre_tx = if mode == "upgrade" {
                let Some(h_pre) = run_dnf5(&["history", "list"]) else {
                    return 1;
                };
                if h_pre.code != Some(0) {
                    return 1;
                }
                parse_max_tx_id(&h_pre.out).unwrap_or(0)
            } else {
                0
            };
            let Some(r) = run_dnf5(&argv) else { return 1 };
            if mode == "dry-run" {
                return u8::from(!dry_run_ok(&r));
            }
            if r.code != Some(0) {
                return 1;
            }
            let Some(h) = run_dnf5(&["history", "list"]) else {
                return 1;
            };
            match (h.code, new_tx_id(pre_tx, parse_max_tx_id(&h.out))) {
                (Some(0), Some(id)) => {
                    println!("tx_id={id}");
                    0
                }
                _ => 1,
            }
        }
        "undo" => {
            let [id] = rest else { return 2 };
            if id.is_empty() || id.len() > 20 || !id.bytes().all(|b| b.is_ascii_digit()) {
                return 2;
            }
            match id.parse::<u64>() {
                Ok(n) if n > 0 => {}
                _ => return 2,
            }
            match run_dnf5(&["history", "undo", id, "-y"]) {
                Some(r) if r.code == Some(0) => 0,
                _ => 1,
            }
        }
        "needs-restarting" => {
            if !rest.is_empty() {
                return 2;
            }
            // dnf5 needs-restarting exits 1 when a restart is advised.
            match run_dnf5(&["needs-restarting", "--reboothint"]) {
                Some(r) if r.code == Some(0) => {
                    println!("reboot_required=0");
                    0
                }
                Some(r) if r.code == Some(1) => {
                    println!("reboot_required=1");
                    0
                }
                _ => 1,
            }
        }
        _ => 2,
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    ExitCode::from(run(&args))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_packages() {
        let ok = vec!["openssl".to_string()];
        assert!(validated_packages(&ok).is_some());
        for bad in ["-y", "kernel-core", "a;b", "systemd", ""] {
            assert!(validated_packages(&[bad.to_string()]).is_none(), "{bad}");
        }
        assert!(validated_packages(&[]).is_none());
        let eleven: Vec<String> = (0..11).map(|i| format!("p{i}")).collect();
        assert!(validated_packages(&eleven).is_none());
    }

    #[test]
    fn tx_id_parse() {
        let out = "ID Command line Date\n98 dnf update x 2026\n97 dnf install y 2026\n";
        assert_eq!(parse_max_tx_id(out), Some(98));
        assert_eq!(parse_max_tx_id("no ids here"), None);
    }

    #[test]
    fn rejects_stale_or_unchanged_tx_id() {
        assert_eq!(new_tx_id(98, Some(99)), Some(99));
        assert_eq!(new_tx_id(98, Some(98)), None);
        assert_eq!(new_tx_id(98, Some(97)), None);
        assert_eq!(new_tx_id(0, Some(1)), Some(1));
        assert_eq!(new_tx_id(98, None), None);
    }

    #[test]
    fn dry_run_classification() {
        let mk = |code, out: &str| Run {
            code,
            out: out.into(),
        };
        assert!(dry_run_ok(&mk(Some(0), "Nothing to do.")));
        assert!(dry_run_ok(&mk(Some(1), "Operation aborted by the user.")));
        assert!(!dry_run_ok(&mk(Some(1), "No match for argument: x")));
        assert!(!dry_run_ok(&mk(
            Some(1),
            "Problem: conflict\nOperation aborted"
        )));
        assert!(!dry_run_ok(&mk(None, "")));
    }

    #[test]
    fn undo_and_usage_rejects() {
        std::env::set_var("RETRIS_TEST_ALLOW_NONROOT", "1");
        for bad in [
            vec!["undo", "-1"],
            vec!["undo", "0"],
            vec!["undo"],
            vec!["x"],
            vec![],
        ] {
            let a: Vec<String> = bad.into_iter().map(String::from).collect();
            assert_eq!(run(&a), 2, "{a:?}");
        }
    }
}
