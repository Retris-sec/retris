# Retris

Local Linux server security visibility. Find listening services, suspicious SSH
authentication failures, and hardening or package risks on your own machine.
The local checks run without a Retris account or a separate Retris server.

> **Published signed beta.** [v0.1.0-beta.1](https://github.com/Retris-sec/retris/releases/tag/v0.1.0-beta.1)
> is for test and development hosts. Retris reports observations and coverage
> limits, not a guarantee of security. A local socket binding does not prove
> Internet reachability.

## Quickstart — signed beta package

Before executing anything, obtain the independent trust reference through an
independently known owner key/fingerprint or an already authenticated maintainer
channel. If that is unavailable, stop; do not invent or trust a new address.
The [independent trust reference](https://retris-verify.pages.dev/) publishes
trust material, not release availability, and predates this release. Compare
the downloaded key file's SHA-256 and full fingerprint with that page, then
verify the downloaded installer's SHA-256 before running it, followed by the
release signature and checksums. Do not use a blind `curl | sh` pipeline, and
do not run a mismatched installer. No two-channel process proves absolute
safety: simultaneous compromise of both channels can invalidate this trust.
The release's
[complete verification, installation, CLI, limitation, and uninstall guide](https://github.com/Retris-sec/retris/releases/tag/v0.1.0-beta.1)
has the exact commands and pinned installer source.

The package targets Linux x86_64 with glibc >= 2.39, Python >= 3.11, and
system GnuPG. It was tested on a clean Ubuntu 24.04.5 VM. Use an ordinary
user on a disposable test host: no sudo is needed, and installation does not
start or enable a service.

After the guide's verified install, use the installed CLI:

```sh
"$HOME/.local/bin/retris-cli" --version
"$HOME/.local/bin/retris-cli" --help
"$HOME/.local/bin/retris-cli" report-host-exposure-summary --top 10
```

These quickstart commands are local and read-only: the exposure summary reports
local socket bindings. For SSH authentication evidence, use the release guide.
Missing or unreadable evidence is not a clean result, and a binding is not proof of Internet
reachability. SSH detection currently counts failed-password events from IPv4
sources, without a time window; do not relax log permissions for Retris.
Distribution-specific checks have coverage limits. The packaged beta includes
`retrisd`, but does not auto-start it. The CLI help may list opt-in commands;
the beta does not provide a web dashboard, hosted Cloud service, automatic
cloud connection, AI audit, automated remediation quickstart, or application
source-code scanning. Follow the release guide for safe uninstall.

## Developer quickstart — Cargo source build

For development, use a trusted Rust toolchain and an explicitly reviewed source
revision. This is separate from the signed package path; no Rust installation is
needed for the packaged beta.

```sh
cargo build --locked -p retris-cli --release
./target/release/retris-cli --version
./target/release/retris-cli --help
./target/release/retris-cli report-host-exposure-summary --top 10
```

The displayed CLI checks are read-only. The source build and checks create no
installed service, account, or daemon. To uninstall the source-built CLI,
remove the binary you built.

For either path, do not post server logs, tokens, credentials, raw reports, or
identifying data publicly. Use [private vulnerability reporting](SECURITY.md)
for suspected vulnerabilities and redact sensitive values.

Retris is dual-licensed under the [MIT License](LICENSE-MIT) or the
[Apache License, Version 2.0](LICENSE-APACHE), at your option.

## Workspace layout

- `crates/retris-core` — shared core library: version and identifier,
  shared error contracts (TASK-003), SSH brute-force detection (TASK-005),
  host-exposure inventory parser and report builder (TASK-007),
  host-exposure summary (TASK-008), and continuous monitoring core
  (TASK-009: scanner, policy engine, JSONL serializer; TASK-010:
  connection tracker with delta events).
- `crates/retrisd` — continuous monitoring daemon. Scans `/proc/net`
  tables for listening and outbound connections, evaluates YAML policy
  rules, emits JSONL events to stdout or file. Supports configurable
  interval (10–3600s), SIGTERM graceful shutdown. Also polls the
  systemd journal for live SSH auth failures (TASK-013, off by
  default, detection-only).
- `crates/retris-cli` — CLI binary. Supports `--version` (`-V`),
  `--help` (`-h`), `detect-ssh-brute-force --log <path>` (TASK-005),
  `report-host-exposure` (TASK-007), `report-host-exposure-summary [--top N]` (TASK-008),
  and `report-vulnerabilities (--advisories <path>|--cache-dir <dir>) [--correlate-exposure] [--enrichment <path>] [--allow-stale] [--format text|json]` (TASK-017, TASK-019).

## Offline Vulnerability Report (TASK-017)

```sh
cargo run -p retris-cli -- report-vulnerabilities --advisories /path/to/bundle.json --format text
```

Read-only, unprivileged, stateless offline vulnerability report for Fedora/RPM hosts (`ID=fedora` in `/etc/os-release`, fixed-argv `/usr/bin/rpm -qa`, excluding `gpg-pubkey` pseudo-packages). It requires a trusted, current advisory bundle supplied by the operator; no advisory feed is automatically enrolled. It compares installed EVR + `SOURCERPM` against an operator-supplied `schema_version: 1` JSON/YAML advisory bundle using pure-Rust `rpmvercmp`. Sets `staleness_warning: true` above 7 days and fails closed (`exit 1`) above 30 days unless `--allow-stale` is passed. Zero network egress, zero local state written, and no automated patching.

## Detection report (TASK-005)

```sh
cargo run -p retris-cli -- detect-ssh-brute-force --log /path/to/auth.log
```

Reads the operator-supplied log file line by line (streaming,
1 MiB per-line cap) and prints an exact, deterministic report to
stdout: the SSH sources with 5 or more failed-password events
(IPv4 only, no time window), ordered by count descending then
address ascending, plus the total lines read and the unparsed
failed-password line count. Usernames and log content are never
printed. Zero findings is a successful run (exit 0). A missing or
unreadable file exits 1 with `error: cannot read log file`; bad
arguments exit 2. The command is read-only, unprivileged, and
stateless: it writes nothing, needs no privilege, and starts no
daemon.

## Host exposure inventory report (TASK-007)

```sh
cargo run -p retris-cli -- report-host-exposure
```

Reads the local socket tables (`/proc/net/tcp`, `/proc/net/tcp6`,
`/proc/net/udp`, `/proc/net/udp6`) line by line (streaming,
65,536-byte per-line cap) and resolves each socket's owner from
`/proc/<pid>/fd` and `/proc/<pid>/comm`, then prints an exact,
deterministic report to stdout: one line per (socket, process)
pair — `protocol local-address port pid process-name` — plus the
counts `sockets listed`, `sockets with unknown owner`, `lines read`,
and `unparsed socket lines`. Lines are ordered by protocol, local
address (byte order), port, then PID; unknown owners sort after
known owners. Only listening TCP sockets are listed (non-LISTEN
TCP lines count as unparsed); every bound UDP socket is listed.
An empty inventory is a successful run (exit 0). A missing or
unreadable socket table exits 1 with
`error: cannot read socket inventory`; exceeding any resource
limit (10,000 sockets, 10,000 report lines, 1,000,000 table lines,
10,000 processes, 100,000 file descriptors, or a 1 MiB report)
exits 1 with `error: socket inventory exceeds limits` and an empty
stdout — there is no partial report and no silent truncation. Bad
arguments exit 2.

The command is read-only, unprivileged, and stateless: it writes
nothing, needs no privilege, starts no daemon, and keeps no state
between runs. It is a point-in-time snapshot of the local host
only: it cannot block, allow, or close a socket, and it says
nothing about traffic or about sockets on other hosts. The process
name is a hint, not an identity — a process can change its name
after the report is taken, and a socket whose owner cannot be
resolved is listed as `unknown unknown` rather than guessed. A UDP
entry is a bound socket, not a listener. The report never includes
a UID, username, command line, environment, executable path, or
remote socket address.

Rust edition 2021, Cargo resolver 2, version 0.1.0, licence
MIT OR Apache-2.0. External dependencies: `serde-saphyr` 3.2.0 (config/rules),
`serde_json` (JSONL output), `ctrlc` (signal handling). `Cargo.lock` is checked in.

## Continuous monitoring daemon (TASK-009, TASK-010 delta events)

YAML config and rules use the maintained `serde-saphyr` 3.2.0 parser. The
hardening policy accepts one UTF-8 document up to 16 MiB per config or rules
input, rejects duplicate keys, merge keys, unsupported tags, and non-finite
numbers, and enforces finite complexity limits. Use ordinary typed YAML and
write booleans as `true` or `false` (case variants are accepted); YAML 1.1
spellings such as `yes`, `no`, `on`, and `off` are rejected. Quoted boolean-like
values remain strings. Flatten unsupported merge syntax when migrating. JSON
support and the 16 KiB
cache metadata cap remain unchanged; this policy does not guarantee compatibility with all
historical YAML or imply blanket safe-Rust guarantees.

```sh
# Create config file
cat > /etc/retris/config.yaml << 'EOF'
scan_interval_secs: 30
rules_path: "/etc/retris/rules.yaml"
output_path: "/var/log/retris/events.jsonl"
EOF

# Create rules file
cat > /etc/retris/rules.yaml << 'EOF'
- id: "public-ssh"
  description: "SSH listening on public interface"
  match:
    type: "listen"
    protocol: ["tcp", "tcp6"]
    local_port: 22
    exposure_class: "public"
  severity: "high"
  tags: ["exposure", "ssh"]

- id: "c2-beacon"
  description: "Repeated outbound to same rare destination"
  match:
    type: "outbound"
    protocol: ["tcp"]
    remote_port: [443, 80, 8080, 8443]
    min_connections: 5
    window_seconds: 300
    unique_destinations: 1
  severity: "critical"
  tags: ["c2", "beacon"]
EOF

# Run daemon
cargo run -p retrisd -- --config /etc/retris/config.yaml
```

The daemon runs foreground, scanning `/proc/net` tables every `scan_interval_secs`
(default 30s, range 10–3600s). Each scan:

1. **Host-exposure inventory** — listening TCP (state 0A/LISTEN) and bound UDP sockets
2. **Outbound connections** — TCP ESTABLISHED (state 01), active UDP (heuristic: tx/rx queue delta)
3. **Owner resolution** — maps socket inodes to PID and process name via `/proc/<pid>/fd`
   (listening sockets and outbound TCP connections)
4. **Connection delta** — the tracker diffs each scan's connection keys
   `(protocol, local/remote addr:port, inode)` against the previous scan and emits
   `connection_opened` when a key appears and `connection_closed` (with the last-seen
   context) when it disappears. First scan emits `opened` for every key; identity ignores
   tx/rx queue depths, so activity alone never produces a delta. At most 10,000 keys are
   tracked (LRU); keys aged out silently never produce a `connection_closed`.
5. **Policy evaluation** — counting/outbound rules (min_connections/window) still evaluate
   against the full current connection set on every scan; other rule types evaluate only
   against connections opened in this scan, so a long-lived listener produces one
   `policy_match`, not one per scan.
6. **Output** — emit order per scan is `connection_closed`, then `connection_opened`, then
   `policy_match`, then `scan_summary`. Output is JSONL to stdout (default) or file
   (`output_path`, append mode). A per-scan 1 MiB output cap drops the remainder of an
   oversized scan (one `warning: scan output truncated` line on stderr); the valid prefix
   is kept.

JSONL event schema (`policy_match` shown; `connection_opened`/`connection_closed` share the
same shape with their own `event_type`, closed events carry the last-seen connection):
```json
{
  "timestamp": "2026-12-08T10:30:45Z",
  "event_type": "policy_match",
  "rule_id": "public-ssh",
  "severity": "high",
  "context": {
    "protocol": "tcp",
    "local_addr": "0.0.0.0",
    "local_port": 22,
    "remote_addr": "0.0.0.0",
    "remote_port": 0,
    "pid": 1234,
    "comm": "sshd",
    "inode": 456789,
    "exposure_class": "public",
    "is_listen": true
  }
}
```

`scan_summary` is emitted once per successful scan (additive field):
```json
{
  "timestamp": "2026-12-08T10:31:15Z",
  "event_type": "scan_summary",
  "summary": {"connections": 42, "opened": 1, "closed": 0, "lines_read": 1204, "unparsed_lines": 3}
}
```

Signal handling: SIGINT/SIGTERM trigger graceful shutdown — flushes pending output, exits 0.

Constraints: unprivileged (reads `/proc` only), no network bind. Output file is opened
in append mode (external rotation). The 10,000-key tracker window silently ages out idle
keys (LRU) — forgetful continuation, see spec TASK-010; the per-scan 1 MiB output cap is
enforced. Known heuristic limitation: if the kernel reuses an inode for the same 5-tuple
within one scan interval, the delta misses that `opened`/`closed` pair.

## Operator temporary firewall block (TASK-011)

The first protective capability: an **operator-explicit** temporary `nft` block of one
`(source, protocol, port)` triple. Nothing blocks automatically — scans, rules, and
detections have no path to the apply operation. Expiry is kernel-enforced (`timeout`
on the set element), so it needs no living agent. All operations are confined to a
dedicated table `inet retris`, chain `retris_temporary` (priority -10, policy accept),
and concat set `blocked_pairs`; the default firewall policy is never touched.

Enabled only by administrator config (default off; detection-only mode needs no socket
and no privilege):

```yaml
ipc_socket_path: "/run/retris/ipc.sock"   # unset = channel disabled
firewall_control_enabled: true            # default false: deny + audit everything
nft_path: "/usr/sbin/nft"                 # optional, default; PATH never consulted
```

The daemon holds `CAP_NET_ADMIN` as an ambient/file capability on its dedicated
account (D13-011; never root, never sudo/setuid). Callers authenticate from the
kernel (`SO_PEERCRED` at accept) and must be root or a member of the
`retris-operators` group; policy is re-checked per request, default-deny. The flow
is fail-closed (AC13): an intent audit record is written **before** any `nft` exec
(a failed intent write means zero invocations), lockout sources (own addresses,
current SSH peers, loopback/link-local/multicast/reserved) are refused, every step
is read-back verified, and a post-apply audit failure rolls the element back.

```sh
# Block 203.0.113.7 -> tcp/22 for 1h (default), with audit reason
cargo run -p retris-cli -- block --socket /run/retris/ipc.sock \
  --source 203.0.113.7 --protocol tcp --port 22 --reason "brute force incident"

# Remove it early (element must exist; --duration 60..86400 on apply only)
cargo run -p retris-cli -- unblock --socket /run/retris/ipc.sock \
  --source 203.0.113.7 --protocol tcp --port 22 --reason "false positive"
```

Re-applying an existing triple refreshes its kernel timeout (deliberate, audited).
Removing a missing element is a clean audited failure. Replies are fixed strings
(`ok`, `request denied`, `invalid request`, `operation failed`) — never caller input.
Audit events (`firewall_applied_intent`, `firewall_applied`, `firewall_removed_intent`,
`firewall_removed`, `firewall_expired`, `firewall_failed`) carry `actor_uid`, source,
protocol, port, and duration in the JSONL stream. See `docs/spec-task-011.html`.

## Live SSH auth events (TASK-013, detection-only)

Continuous, daemon-side SSH authentication monitoring. The daemon polls the systemd
journal through a `journalctl` subprocess and writes one `ssh_auth_event` per failed
SSH password attempt to the same JSONL audit stream as TASK-009/010/011.

**Off by default** — no subprocess is spawned and no cursor file is touched unless the
administrator opts in:

```yaml
ssh_journal_enabled: true
ssh_cursor_path: "/var/lib/retris/ssh_cursor"   # daemon-owned, 0600, required when enabled
journalctl_path: "/usr/bin/journalctl"          # optional, default; PATH never consulted
```

Capability and limits, stated exactly:

- **Detection only.** An `ssh_auth_event` never reaches the TASK-011 firewall apply
  function: there is no code path from the poll loop, the parser, or a policy match to
  it. Blocking stays operator-explicit (`block`/`unblock`).
- **Fedora/systemd-first.** A host without a readable systemd journal (or without the
  binary) fails closed: one `ssh_source_unavailable` event on the transition, no auth
  events, and the scan loop keeps running. Widening to other platforms needs an owner
  decision.
- **Unprivileged.** The daemon never requires uid 0 or `CAP_DAC_READ_SEARCH`. Where the
  host gates the journal, the administrator adds the daemon account to the
  `systemd-journal` group (or grants an equivalent journal read ACL) — a provisioning
  step this software does not perform.
- **At-least-once, not exactly-once.** The cursor advances only after the batch's JSONL
  writes succeed. An audit-write or cursor-write failure leaves the cursor unadvanced
  and the record is replayed next cycle, so duplicates are possible and silent loss is
  not. Failure is also reported on stderr (bounded, sanitized).
- **Gaps are audited, not hidden.** If the cursor's record no longer exists (journal
  rotated or vacuumed), the daemon emits `ssh_cursor_gap`, discards the cursor, and
  reseeds at the tail. Records inside the gap are lost — the loss is recorded, the data
  is not recovered. A corrupt cursor file emits `ssh_cursor_corrupt` and reseeds.
- **First run never backfills.** Only the journal tail's `__CURSOR` is persisted;
  nothing is emitted and no history is read. TASK-005's offline report covers history.
- **Bounded.** Per poll: 1 MiB of journal output and 1,000 auth events; a cut emits
  `ssh_poll_truncated` with `dropped_count` and the cursor stops at the last emitted
  record. Each record is capped at 1 MiB; records that do not parse are counted, never
  emitted.
- **Minimal collection.** Only `source_ipv4`, `result_class` (`failed_password` /
  `invalid_user`), and `identifier` (`sshd` / `sshd-session`) are carried. Usernames are
  parsed past and never stored or emitted; no raw log line is written. `Accepted`
  (successful-login) records are out of scope and never emitted.

```json
{"timestamp":"2026-12-11T00:00:00Z","event_type":"ssh_auth_event",
 "context":{"source_ipv4":"203.0.113.7","result_class":"failed_password","identifier":"sshd"}}
```

Lifecycle events (on transitions only, never per poll): `ssh_source_unavailable`
(sanitized `reason` class), `ssh_source_available`, `ssh_cursor_gap`,
`ssh_cursor_corrupt`, `ssh_cursor_write_failed`, `ssh_poll_truncated`.

The cursor-gap mechanism is pinned by a real-journal probe
(`crates/retrisd/tests/ssh_journal_vacuum.rs`, run on Fedora 44 / systemd 259):
`journalctl --after-cursor` exits 0 on a vanished cursor and silently starts at the
oldest surviving entry, so the daemon detects the gap with an explicit cursor
resolvability read instead. The probe skips itself where the journal is unreadable, so
the Ubuntu CI job stays green.

## Opt-in advisory feed sync & offline vulnerability report (TASK-017, TASK-018, TASK-019)

```sh
# 1. Opt-in download & SHA-256 verification into Class A (0700/0600) user cache:
cargo run -p retris-cli -- sync-advisories \
  --source-url https://example.org/fedora44-advisories.json \
  --sha256 <64-hex>

# 2. Offline vulnerability report from verified cache (or --advisories <path>),
#    optionally correlating listening/bound sockets and local KEV/EPSS metadata:
cargo run -p retris-cli -- report-vulnerabilities \
  --cache-dir ~/.cache/retris/advisories \
  --correlate-exposure \
  --enrichment /path/to/kev-epss.json \
  --format json
```

`sync-advisories` executes `/usr/bin/curl` with strict HTTPS-only,
zero-redirect (`--max-redirs 0`), and `16 MiB` response caps, validates
against SSRF/query-string leaks, verifies the pinned SHA-256 digest and
`schema_version: 1` bundle before atomic promotion, and preserves a
last-known-good (`bundle.lkg.data`) backup. `report-vulnerabilities`
remains 100% offline and fails closed on cache tampering, broad
permissions, symlinks, malformed/oversized enrichment (`> 16 MiB` or
invalid EPSS), or stale feeds (`> 30 days` without `--allow-stale`).

When `--correlate-exposure` is passed, `retris-cli` correlates listening
TCP and bound UDP sockets against vulnerable packages strictly via exact
`/proc/<pid>/exe` + fixed-argv `/usr/bin/rpm -qf` ownership (never
guessing from `comm` alone, flagging `" (deleted)"` executables with
`exe_deleted: true`). Unprivileged runs (`uid != 0`) degrade honestly to
`exposure_correlation_status: partial_unprivileged` with
`unmapped_socket_owners` when `/proc/<pid>/exe` returns `EACCES`, and
correlated sockets always report `local_binding_only: true` (reflecting
local interface binding only, never external Internet reachability).

## Building

```sh
cargo build --workspace
```

## Testing

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
cargo build --workspace
```

## Developing

```sh
cargo run -p retris-cli -- --version
cargo run -p retris-cli -- --help
cargo run -p retrisd
```

Continuous integration runs the same four checks (format, Clippy,
test, build) on `ubuntu-24.04` for every push and pull request
(see `.github/workflows/ci.yml`).
