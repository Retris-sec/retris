//! Privileged IPC wire protocol (TASK-011, first IPC consumer).
//!
//! One length-framed message per connection: 4-byte big-endian
//! total length (header + body), then a fixed header — magic
//! `NXRA`, 2-byte protocol version (`1`), 2-byte operation id,
//! 8-byte request id — then a fixed typed body per operation.
//! Std-only hand-written codec; no serialization dependency.
//! Validation is fail-fast in framing order; unknown
//! operations/fields are denied, never ignored.

use std::net::Ipv4Addr;

use crate::error::Error;
use crate::firewall::BlockProtocol;

/// Magic at the start of every frame header.
pub const PROTOCOL_MAGIC: &[u8; 4] = b"NXRA";
/// The only protocol version accepted.
pub const PROTOCOL_VERSION: u16 = 1;
/// Header size: magic(4) + version(2) + op id(2) + request id(8).
pub const HEADER_LEN: usize = 16;
/// Maximum request frame size including the length prefix (64 KiB).
pub const MAX_REQUEST_BYTES: usize = 65_536;
/// Maximum remediation query response frame size (16 KiB, D-015-02).
pub const MAX_RESPONSE_BYTES: usize = 16_384;
/// Maximum items per `OP_REMED_LIST` page (D-015-02).
pub const MAX_REMED_LIST_LIMIT: u16 = 20;
/// Maximum audit reason length, in Unicode scalar values.
pub const MAX_REASON_CHARS: usize = 256;

/// Operation id: apply a temporary block (privilege-model O4).
pub const OP_BLOCK_APPLY: u16 = 1;
/// Operation id: remove a temporary block (O5).
pub const OP_BLOCK_REMOVE: u16 = 2;
/// Operation id: approve and apply a pending remediation (TASK-015).
pub const OP_REMED_APPROVE: u16 = 3;
/// Operation id: reject a pending remediation (TASK-015).
pub const OP_REMED_REJECT: u16 = 4;
/// Operation id: rollback an applied remediation (TASK-015).
pub const OP_REMED_ROLLBACK: u16 = 5;
/// Operation id: dry-run precheck of a remediation (TASK-015).
pub const OP_REMED_DRY_RUN: u16 = 6;
/// Operation id: list remediation records (TASK-015).
pub const OP_REMED_LIST: u16 = 7;
/// Operation id: show one remediation record (TASK-015).
pub const OP_REMED_SHOW: u16 = 8;

/// Response body codes. `ACK_OK` is the only success code; every
/// other response is a refusal with a generic fixed message.
pub const ACK_OK: u8 = 0;
/// Caller/policy refusal (`request denied`).
pub const ACK_DENIED: u8 = 1;
/// Malformed or invalid request (`invalid request`).
pub const ACK_INVALID: u8 = 2;
/// Operation failed after validation (firewall unchanged or
/// rolled back; `operation failed`).
pub const ACK_FAILED: u8 = 3;

/// The two operations this channel carries. Everything else is
/// denied by default (unknown operation id).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirewallOp {
    Apply,
    Remove,
}

/// One validated daemon request: a closed operation id plus its
/// typed, bounded body. The caller identity is never part of the
/// body — authentication comes from the kernel (SO_PEERCRED).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub op: FirewallOp,
    pub request_id: u64,
    pub source: Ipv4Addr,
    pub protocol: BlockProtocol,
    pub port: u16,
    /// Kernel element timeout in seconds (apply; ignored on remove,
    /// but still range-checked on decode).
    pub duration_secs: u64,
    /// Caller-supplied audit reason (printable only, ≤256 chars).
    pub reason: String,
}

/// One daemon response: the request id echoed back plus a status
/// code. Replies never echo untrusted input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpResponse {
    pub request_id: u64,
    pub ack: u8,
}

/// Why a frame failed validation. The daemon maps every variant
/// to the single generic `invalid request` reply (and audits it);
/// the variant exists for tests and internal logging only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpcError {
    BadLength,
    BadMagic,
    BadVersion,
    UnknownOp,
    TruncatedBody,
    TrailingBytes,
    InvalidField,
    BadUtf8,
    BadReason,
}

impl IpcError {
    /// Generic fixed message for the wire / CLI surface. Never
    /// carries frame content.
    pub fn message(self) -> &'static str {
        "invalid request"
    }
}

impl From<IpcError> for Error {
    fn from(e: IpcError) -> Error {
        Error::usage(e.message())
    }
}

fn put_u16(out: &mut Vec<u8>, v: u16) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u32(out: &mut Vec<u8>, v: u32) {
    out.extend_from_slice(&v.to_be_bytes());
}

fn put_u64(out: &mut Vec<u8>, v: u64) {
    out.extend_from_slice(&v.to_be_bytes());
}

/// Encodes one request frame: 4-byte total length (header + body,
/// excluding the prefix itself), header, then a fixed body:
/// source(4 octets) + protocol(1) + port(2) + duration(4) +
/// reason length(2) + reason bytes (UTF-8).
pub fn encode_request(req: &Request) -> Vec<u8> {
    let proto_byte = match req.protocol {
        BlockProtocol::Tcp => 6u8,
        BlockProtocol::Udp => 17u8,
    };
    let op_id = match req.op {
        FirewallOp::Apply => OP_BLOCK_APPLY,
        FirewallOp::Remove => OP_BLOCK_REMOVE,
    };
    let mut body = Vec::new();
    body.extend_from_slice(&req.source.octets());
    body.push(proto_byte);
    put_u16(&mut body, req.port);
    put_u32(&mut body, req.duration_secs.min(u64::from(u32::MAX)) as u32);
    let reason = req.reason.as_bytes();
    put_u16(&mut body, reason.len() as u16);
    body.extend_from_slice(reason);

    let total = (HEADER_LEN + body.len()) as u32;
    let mut out = Vec::with_capacity(4 + total as usize);
    put_u32(&mut out, total);
    out.extend_from_slice(PROTOCOL_MAGIC);
    put_u16(&mut out, PROTOCOL_VERSION);
    put_u16(&mut out, op_id);
    put_u64(&mut out, req.request_id);
    out.extend_from_slice(&body);
    out
}

/// Encodes one response frame: length(4) + header(16) + ack(1).
pub fn encode_response(resp: &OpResponse) -> Vec<u8> {
    let total = (HEADER_LEN + 1) as u32;
    let mut out = Vec::with_capacity(4 + total as usize);
    put_u32(&mut out, total);
    out.extend_from_slice(PROTOCOL_MAGIC);
    put_u16(&mut out, PROTOCOL_VERSION);
    put_u16(&mut out, 0); // responses carry no operation id
    put_u64(&mut out, resp.request_id);
    out.push(resp.ack);
    out
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], IpcError> {
        if self.pos + n > self.buf.len() {
            return Err(IpcError::TruncatedBody);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, IpcError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, IpcError> {
        let b = self.take(2)?;
        Ok(u16::from_be_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, IpcError> {
        let b = self.take(4)?;
        Ok(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, IpcError> {
        let b = self.take(8)?;
        Ok(u64::from_be_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn remaining(&self) -> usize {
        self.buf.len() - self.pos
    }
}

/// The audit reason-string rules (IPC design §9): at most 256
/// Unicode scalar values; every character printable (no control
/// characters per `char::is_control`, no U+2028/U+2029). An empty
/// string means "no reason given" and is permitted.
pub fn validate_reason(reason: &str) -> Result<(), IpcError> {
    if reason.chars().count() > MAX_REASON_CHARS {
        return Err(IpcError::BadReason);
    }
    for c in reason.chars() {
        if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
            return Err(IpcError::BadReason);
        }
    }
    Ok(())
}

/// Decodes and validates one complete request frame (length
/// prefix included). Validation order: length bound → magic →
/// version → known operation → body fields in range → UTF-8 →
/// reason rules. The first failure stops; nothing after it is
/// read. No free-form commands exist in this protocol.
pub fn decode_request(frame: &[u8]) -> Result<Request, IpcError> {
    if frame.len() < 4 {
        return Err(IpcError::BadLength);
    }
    let total = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if total < HEADER_LEN || 4 + total != frame.len() || frame.len() > MAX_REQUEST_BYTES {
        return Err(IpcError::BadLength);
    }
    let mut r = Reader {
        buf: &frame[4..],
        pos: 0,
    };
    if r.take(4)? != PROTOCOL_MAGIC {
        return Err(IpcError::BadMagic);
    }
    if r.u16()? != PROTOCOL_VERSION {
        return Err(IpcError::BadVersion);
    }
    let op = match r.u16()? {
        OP_BLOCK_APPLY => FirewallOp::Apply,
        OP_BLOCK_REMOVE => FirewallOp::Remove,
        _ => return Err(IpcError::UnknownOp),
    };
    let request_id = r.u64()?;
    let octets = r.take(4)?;
    let source = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
    let protocol = match r.u8()? {
        6 => BlockProtocol::Tcp,
        17 => BlockProtocol::Udp,
        _ => return Err(IpcError::InvalidField),
    };
    let port = r.u16()?;
    if port == 0 {
        return Err(IpcError::InvalidField);
    }
    let duration_secs = u64::from(r.u32()?);
    if !(crate::firewall::MIN_BLOCK_DURATION_SECS..=crate::firewall::MAX_BLOCK_DURATION_SECS)
        .contains(&duration_secs)
    {
        return Err(IpcError::InvalidField);
    }
    let reason_len = r.u16()? as usize;
    if reason_len > r.remaining() {
        return Err(IpcError::TruncatedBody);
    }
    let reason_bytes = r.take(reason_len)?;
    let reason = std::str::from_utf8(reason_bytes)
        .map_err(|_| IpcError::BadUtf8)?
        .to_string();
    validate_reason(&reason)?;
    if r.remaining() != 0 {
        return Err(IpcError::TrailingBytes);
    }
    Ok(Request {
        op,
        request_id,
        source,
        protocol,
        port,
        duration_secs,
        reason,
    })
}

/// Decodes one response frame (CLI side). Returns the response on
/// success; any framing/version problem is a generic error.
pub fn decode_response(frame: &[u8]) -> Result<OpResponse, IpcError> {
    if frame.len() < 4 {
        return Err(IpcError::BadLength);
    }
    let total = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if total != HEADER_LEN + 1 || 4 + total != frame.len() || frame.len() > MAX_REQUEST_BYTES {
        return Err(IpcError::BadLength);
    }
    let mut r = Reader {
        buf: &frame[4..],
        pos: 0,
    };
    if r.take(4)? != PROTOCOL_MAGIC {
        return Err(IpcError::BadMagic);
    }
    if r.u16()? != PROTOCOL_VERSION {
        return Err(IpcError::BadVersion);
    }
    let _op = r.u16()?;
    let request_id = r.u64()?;
    let ack = r.u8()?;
    if ack > ACK_FAILED {
        return Err(IpcError::InvalidField);
    }
    if r.remaining() != 0 {
        return Err(IpcError::TrailingBytes);
    }
    Ok(OpResponse { request_id, ack })
}

/// Maps a response ack code to the CLI-facing fixed message.
pub fn ack_message(ack: u8) -> &'static str {
    match ack {
        ACK_OK => "ok",
        ACK_DENIED => "request denied",
        ACK_INVALID => "invalid request",
        ACK_FAILED => "operation failed",
        _ => "invalid request",
    }
}

/// Typed remediation operations carried over NXRA v1 (TASK-015, D-015-02).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RemediationOp {
    Approve {
        remediation_id: u64,
        reason: String,
    },
    Reject {
        remediation_id: u64,
        reason: String,
    },
    Rollback {
        remediation_id: u64,
        reason: String,
    },
    DryRun {
        remediation_id: u64,
    },
    List {
        state_filter: u8,
        limit: u16,
        offset: u32,
    },
    Show {
        remediation_id: u64,
    },
}

/// One validated remediation IPC request (TASK-015).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationRequest {
    pub request_id: u64,
    pub op: RemediationOp,
}

/// Unified NXRA v1 request enum (TASK-011 firewall ops + TASK-015 remediation ops).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IpcRequest {
    Firewall(Request),
    Remediation(RemediationRequest),
}

/// Summary row returned in `OP_REMED_LIST` / `OP_REMED_SHOW` responses.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationWireItem {
    pub id: u64,
    pub state: u8,
    pub risk_score: u8,
    pub source: Ipv4Addr,
    pub protocol: u8,
    pub port: u16,
    pub duration_secs: u32,
    pub vector: String,
    pub evidence: String,
}

/// Binary response for remediation IPC ops (`3..=8`), capped at [`MAX_RESPONSE_BYTES`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RemediationResponse {
    pub request_id: u64,
    pub ack: u8,
    pub items: Vec<RemediationWireItem>,
}

fn put_str_u16(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    let len = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
    put_u16(out, len);
    out.extend_from_slice(&bytes[..usize::from(len)]);
}

fn read_str_u16(r: &mut Reader<'_>, max_chars: usize) -> Result<String, IpcError> {
    let len = r.u16()? as usize;
    if len > r.remaining() {
        return Err(IpcError::TruncatedBody);
    }
    let bytes = r.take(len)?;
    let s = std::str::from_utf8(bytes)
        .map_err(|_| IpcError::BadUtf8)?
        .to_string();
    if s.chars().count() > max_chars {
        return Err(IpcError::BadReason);
    }
    for c in s.chars() {
        if c.is_control() || c == '\u{2028}' || c == '\u{2029}' {
            return Err(IpcError::BadReason);
        }
    }
    Ok(s)
}

/// Encodes one TASK-015 remediation request frame (`OP_REMED_*` `3..=8`).
pub fn encode_remediation_request(req: &RemediationRequest) -> Vec<u8> {
    let mut body = Vec::new();
    let op_id = match &req.op {
        RemediationOp::Approve {
            remediation_id,
            reason,
        } => {
            put_u64(&mut body, *remediation_id);
            put_str_u16(&mut body, reason);
            OP_REMED_APPROVE
        }
        RemediationOp::Reject {
            remediation_id,
            reason,
        } => {
            put_u64(&mut body, *remediation_id);
            put_str_u16(&mut body, reason);
            OP_REMED_REJECT
        }
        RemediationOp::Rollback {
            remediation_id,
            reason,
        } => {
            put_u64(&mut body, *remediation_id);
            put_str_u16(&mut body, reason);
            OP_REMED_ROLLBACK
        }
        RemediationOp::DryRun { remediation_id } => {
            put_u64(&mut body, *remediation_id);
            OP_REMED_DRY_RUN
        }
        RemediationOp::List {
            state_filter,
            limit,
            offset,
        } => {
            body.push(*state_filter);
            put_u16(&mut body, *limit);
            put_u32(&mut body, *offset);
            OP_REMED_LIST
        }
        RemediationOp::Show { remediation_id } => {
            put_u64(&mut body, *remediation_id);
            OP_REMED_SHOW
        }
    };

    let total = (HEADER_LEN + body.len()) as u32;
    let mut out = Vec::with_capacity(4 + total as usize);
    put_u32(&mut out, total);
    out.extend_from_slice(PROTOCOL_MAGIC);
    put_u16(&mut out, PROTOCOL_VERSION);
    put_u16(&mut out, op_id);
    put_u64(&mut out, req.request_id);
    out.extend_from_slice(&body);
    out
}

/// Decodes any NXRA v1 request frame (`1..=8`), preserving exact validation order.
pub fn decode_any_request(frame: &[u8]) -> Result<IpcRequest, IpcError> {
    if frame.len() < 4 {
        return Err(IpcError::BadLength);
    }
    let total = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if total < HEADER_LEN || 4 + total != frame.len() || frame.len() > MAX_REQUEST_BYTES {
        return Err(IpcError::BadLength);
    }
    let mut r = Reader {
        buf: &frame[4..],
        pos: 0,
    };
    if r.take(4)? != PROTOCOL_MAGIC {
        return Err(IpcError::BadMagic);
    }
    if r.u16()? != PROTOCOL_VERSION {
        return Err(IpcError::BadVersion);
    }
    let op_id = r.u16()?;
    let request_id = r.u64()?;
    match op_id {
        OP_BLOCK_APPLY | OP_BLOCK_REMOVE => {
            let op = if op_id == OP_BLOCK_APPLY {
                FirewallOp::Apply
            } else {
                FirewallOp::Remove
            };
            let octets = r.take(4)?;
            let source = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
            let protocol = match r.u8()? {
                6 => BlockProtocol::Tcp,
                17 => BlockProtocol::Udp,
                _ => return Err(IpcError::InvalidField),
            };
            let port = r.u16()?;
            if port == 0 {
                return Err(IpcError::InvalidField);
            }
            let duration_secs = u64::from(r.u32()?);
            if !(crate::firewall::MIN_BLOCK_DURATION_SECS
                ..=crate::firewall::MAX_BLOCK_DURATION_SECS)
                .contains(&duration_secs)
            {
                return Err(IpcError::InvalidField);
            }
            let reason = read_str_u16(&mut r, MAX_REASON_CHARS)?;
            if r.remaining() != 0 {
                return Err(IpcError::TrailingBytes);
            }
            Ok(IpcRequest::Firewall(Request {
                op,
                request_id,
                source,
                protocol,
                port,
                duration_secs,
                reason,
            }))
        }
        OP_REMED_APPROVE | OP_REMED_REJECT | OP_REMED_ROLLBACK => {
            let remediation_id = r.u64()?;
            if remediation_id == 0 {
                return Err(IpcError::InvalidField);
            }
            let reason = read_str_u16(&mut r, MAX_REASON_CHARS)?;
            if r.remaining() != 0 {
                return Err(IpcError::TrailingBytes);
            }
            let op = match op_id {
                OP_REMED_APPROVE => RemediationOp::Approve {
                    remediation_id,
                    reason,
                },
                OP_REMED_REJECT => RemediationOp::Reject {
                    remediation_id,
                    reason,
                },
                _ => RemediationOp::Rollback {
                    remediation_id,
                    reason,
                },
            };
            Ok(IpcRequest::Remediation(RemediationRequest {
                request_id,
                op,
            }))
        }
        OP_REMED_DRY_RUN | OP_REMED_SHOW => {
            let remediation_id = r.u64()?;
            if remediation_id == 0 {
                return Err(IpcError::InvalidField);
            }
            if r.remaining() != 0 {
                return Err(IpcError::TrailingBytes);
            }
            let op = if op_id == OP_REMED_DRY_RUN {
                RemediationOp::DryRun { remediation_id }
            } else {
                RemediationOp::Show { remediation_id }
            };
            Ok(IpcRequest::Remediation(RemediationRequest {
                request_id,
                op,
            }))
        }
        OP_REMED_LIST => {
            let state_filter = r.u8()?;
            // 0xFF = all states, 0..=6 = RemediationState
            if state_filter != 0xFF && state_filter > 6 {
                return Err(IpcError::InvalidField);
            }
            let limit = r.u16()?;
            if limit == 0 || limit > MAX_REMED_LIST_LIMIT {
                return Err(IpcError::InvalidField);
            }
            let offset = r.u32()?;
            if r.remaining() != 0 {
                return Err(IpcError::TrailingBytes);
            }
            Ok(IpcRequest::Remediation(RemediationRequest {
                request_id,
                op: RemediationOp::List {
                    state_filter,
                    limit,
                    offset,
                },
            }))
        }
        _ => Err(IpcError::UnknownOp),
    }
}

/// Decodes a remediation-only request frame (`OP_REMED_*` `3..=8`).
pub fn decode_remediation_request(frame: &[u8]) -> Result<RemediationRequest, IpcError> {
    match decode_any_request(frame)? {
        IpcRequest::Remediation(r) => Ok(r),
        IpcRequest::Firewall(_) => Err(IpcError::UnknownOp),
    }
}

/// Encodes a remediation response frame (`ack` + bounded item list, `≤ MAX_RESPONSE_BYTES`).
pub fn encode_remediation_response(resp: &RemediationResponse) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(resp.ack);
    let count = resp.items.len().min(usize::from(MAX_REMED_LIST_LIMIT));
    put_u16(&mut body, count as u16);
    for item in resp.items.iter().take(count) {
        put_u64(&mut body, item.id);
        body.push(item.state);
        body.push(item.risk_score);
        body.extend_from_slice(&item.source.octets());
        body.push(item.protocol);
        put_u16(&mut body, item.port);
        put_u32(&mut body, item.duration_secs);
        put_str_u16(&mut body, &item.vector);
        put_str_u16(&mut body, &item.evidence);
    }
    let total = (HEADER_LEN + body.len()) as u32;
    let mut out = Vec::with_capacity(4 + total as usize);
    put_u32(&mut out, total);
    out.extend_from_slice(PROTOCOL_MAGIC);
    put_u16(&mut out, PROTOCOL_VERSION);
    put_u16(&mut out, 0);
    put_u64(&mut out, resp.request_id);
    out.extend_from_slice(&body);
    out
}

/// Decodes and validates a remediation response frame (CLI side).
pub fn decode_remediation_response(frame: &[u8]) -> Result<RemediationResponse, IpcError> {
    if frame.len() < 4 {
        return Err(IpcError::BadLength);
    }
    let total = u32::from_be_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize;
    if total < HEADER_LEN + 3 || 4 + total != frame.len() || frame.len() > MAX_RESPONSE_BYTES {
        return Err(IpcError::BadLength);
    }
    let mut r = Reader {
        buf: &frame[4..],
        pos: 0,
    };
    if r.take(4)? != PROTOCOL_MAGIC {
        return Err(IpcError::BadMagic);
    }
    if r.u16()? != PROTOCOL_VERSION {
        return Err(IpcError::BadVersion);
    }
    let _op = r.u16()?;
    let request_id = r.u64()?;
    let ack = r.u8()?;
    if ack > ACK_FAILED {
        return Err(IpcError::InvalidField);
    }
    let count = r.u16()? as usize;
    if count > usize::from(MAX_REMED_LIST_LIMIT) {
        return Err(IpcError::InvalidField);
    }
    let mut items = Vec::with_capacity(count);
    for _ in 0..count {
        let id = r.u64()?;
        let state = r.u8()?;
        let risk_score = r.u8()?;
        let octets = r.take(4)?;
        let source = Ipv4Addr::new(octets[0], octets[1], octets[2], octets[3]);
        let protocol = r.u8()?;
        let port = r.u16()?;
        let duration_secs = r.u32()?;
        let vector = read_str_u16(&mut r, MAX_REASON_CHARS)?;
        let evidence = read_str_u16(&mut r, MAX_REASON_CHARS)?;
        items.push(RemediationWireItem {
            id,
            state,
            risk_score,
            source,
            protocol,
            port,
            duration_secs,
            vector,
            evidence,
        });
    }
    if r.remaining() != 0 {
        return Err(IpcError::TrailingBytes);
    }
    Ok(RemediationResponse {
        request_id,
        ack,
        items,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Request {
        Request {
            op: FirewallOp::Apply,
            request_id: 0x0102_0304_0506_0708,
            source: Ipv4Addr::new(203, 0, 113, 7),
            protocol: BlockProtocol::Tcp,
            port: 22,
            duration_secs: 3600,
            reason: "brute force".into(),
        }
    }

    #[test]
    fn request_round_trip() {
        let req = sample();
        let frame = encode_request(&req);
        assert_eq!(decode_request(&frame), Ok(req));
        let rm = Request {
            op: FirewallOp::Remove,
            ..sample()
        };
        assert_eq!(decode_request(&encode_request(&rm)), Ok(rm));
    }

    #[test]
    fn response_round_trip() {
        for ack in [ACK_OK, ACK_DENIED, ACK_INVALID, ACK_FAILED] {
            let resp = OpResponse {
                request_id: 42,
                ack,
            };
            assert_eq!(decode_response(&encode_response(&resp)), Ok(resp));
        }
    }

    #[test]
    fn rejects_bad_framing() {
        let mut f = encode_request(&sample());
        assert_eq!(decode_request(&f[..3]), Err(IpcError::BadLength));
        f[0] = 0xFF; // absurd total length
        assert_eq!(decode_request(&f), Err(IpcError::BadLength));
        let mut f = encode_request(&sample());
        f.truncate(f.len() - 1);
        assert_eq!(decode_request(&f), Err(IpcError::BadLength));
    }

    #[test]
    fn rejects_bad_magic_and_version() {
        let mut f = encode_request(&sample());
        f[4] = b'X';
        assert_eq!(decode_request(&f), Err(IpcError::BadMagic));
        let mut f = encode_request(&sample());
        f[9] = 2; // version low byte
        assert_eq!(decode_request(&f), Err(IpcError::BadVersion));
    }

    #[test]
    fn rejects_unknown_op_and_trailing_bytes() {
        let mut f = encode_request(&sample());
        f[11] = 99; // op id low byte
        assert_eq!(decode_request(&f), Err(IpcError::UnknownOp));
        let mut f = encode_request(&sample());
        f.push(0);
        // adjust total length so framing passes but body has junk
        let total = (f.len() - 4) as u32;
        f[0..4].copy_from_slice(&total.to_be_bytes());
        assert_eq!(decode_request(&f), Err(IpcError::TrailingBytes));
    }

    #[test]
    fn rejects_out_of_range_fields() {
        let mut req = sample();
        req.port = 0;
        assert_eq!(
            decode_request(&encode_request(&req)),
            Err(IpcError::InvalidField)
        );
        let mut req = sample();
        req.duration_secs = 59;
        assert_eq!(
            decode_request(&encode_request(&req)),
            Err(IpcError::InvalidField)
        );
        let mut req = sample();
        req.duration_secs = 86_401;
        assert_eq!(
            decode_request(&encode_request(&req)),
            Err(IpcError::InvalidField)
        );
    }

    #[test]
    fn reason_rules() {
        assert!(validate_reason("").is_ok());
        assert!(validate_reason("incident 42").is_ok());
        assert!(validate_reason(&"x".repeat(256)).is_ok());
        assert_eq!(validate_reason(&"x".repeat(257)), Err(IpcError::BadReason));
        assert_eq!(validate_reason("a\nb"), Err(IpcError::BadReason));
        assert_eq!(validate_reason("a\u{1b}[31mb"), Err(IpcError::BadReason));
        assert_eq!(validate_reason("a\u{2028}b"), Err(IpcError::BadReason));
        assert_eq!(validate_reason("a\u{2029}b"), Err(IpcError::BadReason));
        assert_eq!(validate_reason("a\0b"), Err(IpcError::BadReason));
        // non-ASCII letters are permitted
        assert!(validate_reason("mật khẩu").is_ok());
    }

    #[test]
    fn bad_reason_over_the_wire() {
        let mut req = sample();
        req.reason = "ok\ninjected".into();
        assert_eq!(
            decode_request(&encode_request(&req)),
            Err(IpcError::BadReason)
        );
    }

    #[test]
    fn constants_match_ipc_design() {
        assert_eq!(MAX_REQUEST_BYTES, 65_536);
        assert_eq!(MAX_RESPONSE_BYTES, 16_384);
        assert_eq!(MAX_REMED_LIST_LIMIT, 20);
        assert_eq!(MAX_REASON_CHARS, 256);
        assert_eq!(PROTOCOL_VERSION, 1);
        assert_eq!(ack_message(ACK_DENIED), "request denied");
        assert_eq!(ack_message(ACK_INVALID), "invalid request");
        assert_eq!(ack_message(ACK_FAILED), "operation failed");
    }

    #[test]
    fn remediation_requests_round_trip() {
        let cases = [
            RemediationRequest {
                request_id: 101,
                op: RemediationOp::Approve {
                    remediation_id: 7,
                    reason: "verified brute force".into(),
                },
            },
            RemediationRequest {
                request_id: 102,
                op: RemediationOp::Reject {
                    remediation_id: 8,
                    reason: "false positive".into(),
                },
            },
            RemediationRequest {
                request_id: 103,
                op: RemediationOp::Rollback {
                    remediation_id: 9,
                    reason: "operator undo".into(),
                },
            },
            RemediationRequest {
                request_id: 104,
                op: RemediationOp::DryRun { remediation_id: 10 },
            },
            RemediationRequest {
                request_id: 105,
                op: RemediationOp::List {
                    state_filter: 0xFF,
                    limit: 20,
                    offset: 0,
                },
            },
            RemediationRequest {
                request_id: 106,
                op: RemediationOp::Show { remediation_id: 11 },
            },
        ];
        for case in &cases {
            let frame = encode_remediation_request(case);
            assert_eq!(decode_remediation_request(&frame), Ok(case.clone()));
            assert_eq!(
                decode_any_request(&frame),
                Ok(IpcRequest::Remediation(case.clone()))
            );
        }
    }

    #[test]
    fn remediation_response_round_trip() {
        let resp = RemediationResponse {
            request_id: 77,
            ack: ACK_OK,
            items: vec![RemediationWireItem {
                id: 5,
                state: 0,
                risk_score: 85,
                source: Ipv4Addr::new(203, 0, 113, 5),
                protocol: 6,
                port: 22,
                duration_secs: 3600,
                vector: "ssh_brute_force".into(),
                evidence: "attempts=25".into(),
            }],
        };
        let frame = encode_remediation_response(&resp);
        assert!(frame.len() <= MAX_RESPONSE_BYTES);
        assert_eq!(decode_remediation_response(&frame), Ok(resp));
    }

    #[test]
    fn remediation_decoders_reject_adversarial_corpus_without_panic() {
        // SR-FUZZ-1 deterministic corpus covering truncated, oversized, bad-id,
        // bad-limit, bad-filter, control-char, and arbitrary byte payloads.
        let mut bad_limit = encode_remediation_request(&RemediationRequest {
            request_id: 1,
            op: RemediationOp::List {
                state_filter: 0xFF,
                limit: 21,
                offset: 0,
            },
        });
        assert_eq!(
            decode_remediation_request(&bad_limit),
            Err(IpcError::InvalidField)
        );
        bad_limit[20] = 9; // invalid state_filter
        assert_eq!(
            decode_remediation_request(&bad_limit),
            Err(IpcError::InvalidField)
        );

        let zero_id = encode_remediation_request(&RemediationRequest {
            request_id: 2,
            op: RemediationOp::Approve {
                remediation_id: 0,
                reason: "ok".into(),
            },
        });
        assert_eq!(
            decode_remediation_request(&zero_id),
            Err(IpcError::InvalidField)
        );

        let bad_reason = encode_remediation_request(&RemediationRequest {
            request_id: 3,
            op: RemediationOp::Rollback {
                remediation_id: 1,
                reason: "bad\u{2028}line".into(),
            },
        });
        assert_eq!(
            decode_remediation_request(&bad_reason),
            Err(IpcError::BadReason)
        );

        for seed in 0u8..=32 {
            let fuzz: Vec<u8> = (0..usize::from(seed))
                .map(|i| seed.wrapping_mul(i as u8 + 7))
                .collect();
            let _ = decode_any_request(&fuzz);
            let _ = decode_remediation_response(&fuzz);
        }
    }
}
