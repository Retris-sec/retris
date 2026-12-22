//! Safe `TemporaryFirewallBlock` executor reusing TASK-011 `/usr/sbin/nft`
//! fixed-argv execution, `CAP_NET_ADMIN` CapEff verification, and `/proc/net`
//! lockout prevention (TASK-015 D-015-01).

use std::path::{Path, PathBuf};
#[allow(clippy::disallowed_types)]
use std::process::{Command, Stdio};
use std::time::Duration;

use retris_core::{
    add_element_argv, delete_element_argv, ensure_chain_argv, ensure_rule_argv, ensure_set_argv,
    ensure_table_argv, list_set_argv, list_table_argv, listed_contains, listed_contains_triple,
    parse_listed_elements, parse_own_ipv4_addrs, scan_connections, table_has_enforcement_rule,
    validate_block, BlockRequest, DaemonConfig, LockoutContext, SocketProtocol,
    MAX_NFT_OUTPUT_BYTES, PROD_NFT_PATH,
};

const CAP_NET_ADMIN_BIT: u64 = 1 << 12;
const NFT_EXEC_TIMEOUT: Duration = Duration::from_secs(10);

/// Checks effective `CAP_NET_ADMIN` via `/proc/self/status` (or debug-only seam).
pub fn has_net_admin(source_root: &Path) -> bool {
    #[cfg(debug_assertions)]
    if std::env::var("RETRIS_TEST_CAP_NET_ADMIN").as_deref() == Ok("1") {
        return true;
    }
    let Ok(content) = std::fs::read_to_string(source_root.join("self").join("status")) else {
        return false;
    };
    for line in content.lines() {
        if let Some(rest) = line.strip_prefix("CapEff:") {
            if let Some(mask) = rest
                .split_whitespace()
                .next()
                .and_then(|v| u64::from_str_radix(v, 16).ok())
            {
                return mask & CAP_NET_ADMIN_BIT != 0;
            }
        }
    }
    false
}

/// Builds live [`LockoutContext`] from `/proc/net` and `net/fib_trie`.
pub fn build_lockout_context(root: &Path) -> LockoutContext {
    let mut ctx = LockoutContext::default();
    let mut udp_state = std::collections::BTreeMap::new();
    if let Ok(scan) = scan_connections(root, &mut udp_state) {
        for c in &scan.connections {
            if c.is_listen {
                continue;
            }
            let is_sshd = c.comm.as_deref().is_some_and(|comm| {
                comm == "sshd" || comm.starts_with("sshd-") || comm.starts_with("sshd:")
            });
            if is_sshd {
                if let SocketProtocol::Tcp | SocketProtocol::Tcp6 = c.protocol {
                    if let std::net::IpAddr::V4(peer) = c.remote_addr {
                        if !ctx.ssh_peers.contains(&peer) {
                            ctx.ssh_peers.push(peer);
                        }
                    }
                }
            }
        }
    }
    if let Ok(fib) = std::fs::read_to_string(root.join("net").join("fib_trie")) {
        ctx.own_addrs = parse_own_ipv4_addrs(&fib);
    }
    ctx
}

/// Precheck without side effects (used by both `approve` and `dry-run`).
pub fn precheck_block(
    config: &DaemonConfig,
    root: &Path,
    block: &BlockRequest,
) -> Result<(), &'static str> {
    if !config.remediation_enabled {
        return Err("remediation disabled");
    }
    if !has_net_admin(root) {
        return Err("missing CAP_NET_ADMIN");
    }
    let ctx = build_lockout_context(root);
    if validate_block(block, &ctx).is_err() {
        return Err("target blocked by lockout or range guard");
    }
    let nft_path = resolve_nft_path(config);
    if !nft_path.is_file() {
        return Err("nft binary unavailable");
    }
    Ok(())
}

pub fn resolve_nft_path(config: &DaemonConfig) -> PathBuf {
    PathBuf::from(
        config
            .nft_path
            .as_deref()
            .filter(|p| !p.is_empty())
            .unwrap_or(PROD_NFT_PATH),
    )
}

#[allow(clippy::disallowed_methods, clippy::disallowed_types)]
fn run_nft(nft_path: &Path, argv: &[String]) -> Result<String, ()> {
    let mut child = Command::new(nft_path)
        .args(argv)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| ())?;
    let mut out_pipe = child.stdout.take().ok_or(())?;
    let reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 8192];
        loop {
            match out_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    buf.extend_from_slice(&chunk[..n]);
                    if buf.len() > MAX_NFT_OUTPUT_BYTES {
                        break;
                    }
                }
                Err(_) => break,
            }
        }
        buf
    });
    let deadline = std::time::Instant::now() + NFT_EXEC_TIMEOUT;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if std::time::Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(());
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => return Err(()),
        }
    };
    let buf = reader.join().map_err(|_| ())?;
    if buf.len() > MAX_NFT_OUTPUT_BYTES || !status.success() {
        return Err(());
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

use std::io::Read as _;

/// Applies a validated [`BlockRequest`] via `nft` (without read-back verify).
pub fn apply_block(nft_path: &Path, block: &BlockRequest) -> retris_core::Result<()> {
    let map_err = |()| retris_core::Error::internal("nft exec failed");
    run_nft(nft_path, &ensure_table_argv()).map_err(map_err)?;
    run_nft(nft_path, &ensure_chain_argv()).map_err(map_err)?;
    run_nft(nft_path, &ensure_set_argv()).map_err(map_err)?;
    let table = run_nft(nft_path, &list_table_argv()).map_err(map_err)?;
    if !table_has_enforcement_rule(&table) {
        run_nft(nft_path, &ensure_rule_argv()).map_err(map_err)?;
    }
    run_nft(nft_path, &add_element_argv(block)).map_err(map_err)?;
    Ok(())
}

/// Checks via `nft list set` read-back whether `block` is present with timeout.
pub fn is_block_present(nft_path: &Path, block: &BlockRequest) -> retris_core::Result<bool> {
    let out = run_nft(nft_path, &list_set_argv())
        .map_err(|()| retris_core::Error::internal("nft exec failed"))?;
    let els = parse_listed_elements(&out)?;
    Ok(listed_contains(&els, block))
}

/// Checks via `nft list set` read-back whether `(source, protocol, port)` triple exists (ignoring timeout).
pub fn is_triple_present(nft_path: &Path, block: &BlockRequest) -> retris_core::Result<bool> {
    let out = run_nft(nft_path, &list_set_argv())
        .map_err(|()| retris_core::Error::internal("nft exec failed"))?;
    let els = parse_listed_elements(&out)?;
    Ok(listed_contains_triple(&els, block))
}

/// Deletes `block` from the `nft` set (if present) and confirms removal via read-back.
pub fn remove_block_and_confirm(nft_path: &Path, block: &BlockRequest) -> retris_core::Result<()> {
    let map_err = |()| retris_core::Error::internal("nft exec failed");
    let before_out = run_nft(nft_path, &list_set_argv()).map_err(map_err)?;
    let before = parse_listed_elements(&before_out)?;
    if listed_contains_triple(&before, block) {
        run_nft(nft_path, &delete_element_argv(block)).map_err(map_err)?;
    }
    let after_out = run_nft(nft_path, &list_set_argv()).map_err(map_err)?;
    let after = parse_listed_elements(&after_out)?;
    if listed_contains_triple(&after, block) {
        return Err(retris_core::Error::internal("nft element still present"));
    }
    Ok(())
}
