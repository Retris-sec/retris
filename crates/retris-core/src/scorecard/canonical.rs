//! Restricted RFC 8785 (JCS) canonical serializer and strict validator for
//! `PostureScorecardV1` (`TASK-030`, `D-029-05`, spec §6.2 & §6.5).
//!
//! Design rules:
//! - Reject non-canonical input; NEVER silently recanonicalize.
//! - Reject duplicate decoded keys (including escape-equivalent keys such as
//!   `"a"` and `"\u0061"`) with `duplicate_field` ahead of
//!   `non_canonical_encoding`.
//! - Reject `null`, floats, exponents, `-0`, leading zeros, lone surrogates,
//!   non-ASCII strings, BOM, trailing whitespace/newlines, forbidden fields,
//!   unknown fields, and cross-field semantic inconsistencies.
//! - ZERO value echo in returned errors (only stable machine-readable code).
//! - No `unwrap()` / `expect()` in production paths.

use std::collections::{BTreeMap, BTreeSet};

use crate::error::{Error, Result};
use crate::vuln::sha256_hex;

use super::{
    classify_priority, compute_freshness, compute_summary, derive_advisory_provenance,
    derive_evidence_completeness, is_lower_sha256_hex, is_valid_distro_version, is_valid_uuid_v4,
    parse_strict_utc_seconds, AdvisoryFreshness, AdvisoryMeta, AdvisoryProvenance,
    AdvisorySourceKind, AssessmentValidity, BandCounts, Completeness, CorrelationCompleteness,
    CorrelationState, EnrichmentState, EpssInfo, EpssState, EvidenceCompleteness, ExposureState,
    ExposureSummaryEntry, FindingConfidence, FindingExposure, FindingMatchConfidence,
    FindingPriority, FindingSeverity, GenerationSource, GeneratorInfo, HostArch, HostContext,
    HostDistro, KevState, PostureScorecardV1, PriorityBand, PriorityInput, PriorityReason,
    Provenance, RulesetVersion, ScorecardFinding, ScorecardMode, ScorecardSummary, ServiceClass,
    SeverityCounts, SummaryExposureClass, SummaryProtocol, CONTRACT_NAME, GENERATOR_NAME,
    MAX_COUNT, MAX_CVE_IDS, MAX_EVIDENCE_AGE_SECS, MAX_EXPOSURE_SUMMARY_ENTRIES, MAX_FINDINGS,
    MAX_FINDING_SERVICE_CLASSES, MAX_JSON_DEPTH, MAX_JSON_ELEMENTS, MAX_PAYLOAD_BYTES,
    MAX_SOCKET_COUNT, REQUIRED_SCOPE_LIMITATIONS, SCHEMA_VERSION,
};

/// Exact closed forbidden field-name list (spec §6.5).
pub const FORBIDDEN_FIELDS: [&str; 21] = [
    "hostname",
    "host_id",
    "ip",
    "ip_address",
    "port",
    "username",
    "user",
    "pid",
    "process_name",
    "comm",
    "exe_path",
    "cmdline",
    "log",
    "journal",
    "secret",
    "token",
    "password",
    "packages",
    "inventory",
    "notes",
    "extensions",
];

/// Machine-readable validation error with zero value echo (spec §6.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationError {
    pub code: &'static str,
}

impl ValidationError {
    pub const fn new(code: &'static str) -> Self {
        Self { code }
    }
}

/// Validation options supplied by the caller/receiver.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidationOptions {
    pub mode: ScorecardMode,
    pub support_v2: bool,
    pub now_utc_secs: Option<i64>,
    pub allow_stale: bool,
    pub check_evidence_age: bool,
    pub trusted_manifest_sha256: Option<String>,
}

impl Default for ValidationOptions {
    fn default() -> Self {
        Self {
            mode: ScorecardMode::Audit,
            support_v2: true,
            now_utc_secs: None,
            allow_stale: false,
            check_evidence_age: true,
            trusted_manifest_sha256: None,
        }
    }
}

/// Successfully validated scorecard plus derived metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedScorecard {
    pub scorecard: PostureScorecardV1,
    pub scorecard_sha256: String,
    pub evidence_completeness: EvidenceCompleteness,
    pub advisory_provenance: AdvisoryProvenance,
}

/// Serializes a `PostureScorecardV1` to exact restricted JCS canonical UTF-8 JSON.
/// No BOM, no trailing newline, ASCII-sorted keys at every object level.
pub fn serialize_canonical(sc: &PostureScorecardV1) -> Result<String> {
    let mut out = String::with_capacity(1024);
    out.push('{');

    // Top-level keys in exact ASCII lexicographical order:
    // advisory, assessment_id, completeness, contract, (exposure_summary),
    // findings, generated_at_utc, generator, host_context, provenance,
    // ruleset_version, schema_version, scope_limitations, summary
    out.push_str("\"advisory\":{");
    if let Some(ref digest) = sc.advisory.bundle_sha256 {
        push_kv_str(&mut out, "bundle_sha256", digest, true)?;
        push_kv_str(
            &mut out,
            "feed_generated_at_utc",
            &sc.advisory.feed_generated_at_utc,
            false,
        )?;
    } else {
        push_kv_str(
            &mut out,
            "feed_generated_at_utc",
            &sc.advisory.feed_generated_at_utc,
            true,
        )?;
    }
    push_kv_str(&mut out, "freshness", sc.advisory.freshness.as_str(), false)?;
    push_kv_str(
        &mut out,
        "source_kind",
        sc.advisory.source_kind.as_str(),
        false,
    )?;
    out.push('}');

    push_kv_str(&mut out, "assessment_id", &sc.assessment_id, false)?;

    out.push_str(",\"completeness\":{");
    push_kv_u32(
        &mut out,
        "advisories_evaluated",
        sc.completeness.advisories_evaluated,
        true,
    );
    out.push_str(",\"correlation\":{");
    push_kv_bool(
        &mut out,
        "attempted",
        sc.completeness.correlation.attempted,
        true,
    );
    push_kv_bool(
        &mut out,
        "collection_capped",
        sc.completeness.correlation.collection_capped,
        false,
    );
    push_kv_u32(
        &mut out,
        "mapped_socket_owners",
        sc.completeness.correlation.mapped_socket_owners,
        false,
    );
    push_kv_str(
        &mut out,
        "state",
        sc.completeness.correlation.state.as_str(),
        false,
    )?;
    push_kv_u32(
        &mut out,
        "unknown_owner_sockets",
        sc.completeness.correlation.unknown_owner_sockets,
        false,
    );
    push_kv_u32(
        &mut out,
        "unmapped_socket_owners",
        sc.completeness.correlation.unmapped_socket_owners,
        false,
    );
    out.push('}');
    push_kv_str(
        &mut out,
        "enrichment_state",
        sc.completeness.enrichment_state.as_str(),
        false,
    )?;
    push_kv_u32(
        &mut out,
        "findings_total",
        sc.completeness.findings_total,
        false,
    );
    push_kv_bool(
        &mut out,
        "findings_truncated",
        sc.completeness.findings_truncated,
        false,
    );
    push_kv_u32(
        &mut out,
        "packages_scanned",
        sc.completeness.packages_scanned,
        false,
    );
    out.push('}');

    push_kv_str(&mut out, "contract", &sc.contract, false)?;

    if let Some(ref entries) = sc.exposure_summary {
        out.push_str(",\"exposure_summary\":[");
        for (idx, e) in entries.iter().enumerate() {
            if idx > 0 {
                out.push(',');
            }
            out.push('{');
            push_kv_str(&mut out, "exposure_class", e.exposure_class.as_str(), true)?;
            push_kv_bool(&mut out, "owner_known", e.owner_known, false);
            push_kv_str(&mut out, "protocol", e.protocol.as_str(), false)?;
            push_kv_str(&mut out, "service_class", e.service_class.as_str(), false)?;
            push_kv_u32(&mut out, "socket_count", e.socket_count, false);
            out.push('}');
        }
        out.push(']');
    }

    out.push_str(",\"findings\":[");
    for (idx, f) in sc.findings.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        // advisory_id, arch, confidence, cve_ids, epss, exposure, fixed_evr,
        // installed_evr, kev, match_confidence, package_name, priority, severity
        out.push('{');
        push_kv_str(&mut out, "advisory_id", &f.advisory_id, true)?;
        push_kv_str(&mut out, "arch", &f.arch, false)?;
        push_kv_str(&mut out, "confidence", f.confidence.as_str(), false)?;
        out.push_str(",\"cve_ids\":[");
        for (ci, cve) in f.cve_ids.iter().enumerate() {
            if ci > 0 {
                out.push(',');
            }
            push_ascii_json_str(&mut out, cve)?;
        }
        out.push(']');
        out.push_str(",\"epss\":{");
        push_kv_str(&mut out, "state", f.epss.state.as_str(), true)?;
        out.push('}');
        out.push_str(",\"exposure\":{");
        push_kv_bool(&mut out, "owner_known", f.exposure.owner_known, true);
        out.push_str(",\"service_classes\":[");
        for (si, cls) in f.exposure.service_classes.iter().enumerate() {
            if si > 0 {
                out.push(',');
            }
            push_ascii_json_str(&mut out, cls.as_str())?;
        }
        out.push(']');
        push_kv_str(&mut out, "state", f.exposure.state.as_str(), false)?;
        out.push('}');
        push_kv_str(&mut out, "fixed_evr", &f.fixed_evr, false)?;
        push_kv_str(&mut out, "installed_evr", &f.installed_evr, false)?;
        push_kv_str(&mut out, "kev", f.kev.as_str(), false)?;
        push_kv_str(
            &mut out,
            "match_confidence",
            f.match_confidence.as_str(),
            false,
        )?;
        push_kv_str(&mut out, "package_name", &f.package_name, false)?;
        out.push_str(",\"priority\":{");
        push_kv_str(&mut out, "band", f.priority.band.as_str(), true)?;
        out.push_str(",\"reasons\":[");
        for (ri, r) in f.priority.reasons.iter().enumerate() {
            if ri > 0 {
                out.push(',');
            }
            push_ascii_json_str(&mut out, r.as_str())?;
        }
        out.push(']');
        push_kv_str(&mut out, "validity", f.priority.validity.as_str(), false)?;
        out.push('}');
        push_kv_str(&mut out, "severity", f.severity.as_str(), false)?;
        out.push('}');
    }
    out.push(']');

    push_kv_str(&mut out, "generated_at_utc", &sc.generated_at_utc, false)?;

    out.push_str(",\"generator\":{");
    push_kv_str(&mut out, "name", &sc.generator.name, true)?;
    push_kv_str(&mut out, "version", &sc.generator.version, false)?;
    out.push('}');

    out.push_str(",\"host_context\":{");
    push_kv_str(&mut out, "arch", sc.host_context.arch.as_str(), true)?;
    push_kv_str(&mut out, "distro", sc.host_context.distro.as_str(), false)?;
    push_kv_str(
        &mut out,
        "distro_version",
        &sc.host_context.distro_version,
        false,
    )?;
    out.push('}');

    out.push_str(",\"provenance\":{");
    push_kv_str(
        &mut out,
        "generation",
        sc.provenance.generation.as_str(),
        true,
    )?;
    out.push('}');

    push_kv_str(
        &mut out,
        "ruleset_version",
        sc.ruleset_version.as_str(),
        false,
    )?;
    push_kv_u32(&mut out, "schema_version", sc.schema_version, false);

    out.push_str(",\"scope_limitations\":[");
    for (idx, item) in sc.scope_limitations.iter().enumerate() {
        if idx > 0 {
            out.push(',');
        }
        push_ascii_json_str(&mut out, item)?;
    }
    out.push(']');

    out.push_str(",\"summary\":{");
    out.push_str("\"band_counts\":{");
    push_kv_u32(&mut out, "P0", sc.summary.band_counts.p0, true);
    push_kv_u32(&mut out, "P1", sc.summary.band_counts.p1, false);
    push_kv_u32(&mut out, "P2", sc.summary.band_counts.p2, false);
    push_kv_u32(&mut out, "P3", sc.summary.band_counts.p3, false);
    out.push('}');
    push_kv_bool(&mut out, "has_p0", sc.summary.has_p0, false);
    out.push_str(",\"severity_counts\":{");
    push_kv_u32(
        &mut out,
        "critical",
        sc.summary.severity_counts.critical,
        true,
    );
    push_kv_u32(&mut out, "high", sc.summary.severity_counts.high, false);
    push_kv_u32(&mut out, "low", sc.summary.severity_counts.low, false);
    push_kv_u32(&mut out, "medium", sc.summary.severity_counts.medium, false);
    push_kv_u32(
        &mut out,
        "unknown",
        sc.summary.severity_counts.unknown,
        false,
    );
    out.push('}');
    out.push('}');

    out.push('}');
    Ok(out)
}

fn push_kv_str(out: &mut String, key: &str, val: &str, first: bool) -> Result<()> {
    if !first {
        out.push(',');
    }
    push_ascii_json_str(out, key)?;
    out.push(':');
    push_ascii_json_str(out, val)
}

fn push_kv_u32(out: &mut String, key: &str, val: u32, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str("\":");
    out.push_str(&val.to_string());
}

fn push_kv_bool(out: &mut String, key: &str, val: bool, first: bool) {
    if !first {
        out.push(',');
    }
    out.push('"');
    out.push_str(key);
    out.push_str(if val { "\":true" } else { "\":false" });
}

fn push_ascii_json_str(out: &mut String, s: &str) -> Result<()> {
    if !s.is_ascii() {
        return Err(Error::internal(
            "non-ascii string forbidden in scorecard v1",
        ));
    }
    out.push('"');
    for b in s.bytes() {
        match b {
            b'"' => out.push_str("\\\""),
            b'\\' => out.push_str("\\\\"),
            0x00..=0x1f | 0x7f => {
                return Err(Error::internal(
                    "control character forbidden in scorecard v1",
                ));
            }
            _ => out.push(b as char),
        }
    }
    out.push('"');
    Ok(())
}

// ---------------------------------------------------------------------------
// Strict token-level JSON/JCS parser & validator (no serde_json last-wins!)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
enum JVal {
    Object(Vec<(String, JVal)>),
    Array(Vec<JVal>),
    Str(String),
    Int(u64),
    NegInt,
    Float,
    Bool(bool),
    Null,
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    elements: usize,
    saw_duplicate_key: bool,
    saw_non_canonical: bool,
}

impl<'a> Parser<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self {
            bytes,
            pos: 0,
            elements: 0,
            saw_duplicate_key: false,
            saw_non_canonical: false,
        }
    }

    fn bump_element(&mut self) -> std::result::Result<(), &'static str> {
        self.elements = self.elements.saturating_add(1);
        if self.elements > MAX_JSON_ELEMENTS {
            return Err("malformed_json");
        }
        Ok(())
    }

    fn skip_ws(&mut self) {
        let start = self.pos;
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\t' | b'\r' | b'\n')
        {
            self.pos += 1;
        }
        if self.pos > start {
            self.saw_non_canonical = true;
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_root(&mut self) -> std::result::Result<JVal, &'static str> {
        // Detect UTF-8 BOM without masking duplicate keys if any follow.
        if self.bytes.starts_with(&[0xef, 0xbb, 0xbf]) {
            self.saw_non_canonical = true;
            self.pos = 3;
        }
        self.skip_ws();
        let val = self.parse_value(0)?;
        self.skip_ws();
        if self.pos != self.bytes.len() {
            return Err("malformed_json");
        }
        if self.saw_duplicate_key {
            return Err("duplicate_field");
        }
        if self.saw_non_canonical {
            return Err("non_canonical_encoding");
        }
        Ok(val)
    }

    fn parse_value(&mut self, depth: usize) -> std::result::Result<JVal, &'static str> {
        self.bump_element()?;
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_object(depth + 1),
            Some(b'[') => self.parse_array(depth + 1),
            Some(b'"') => Ok(JVal::Str(self.parse_string()?)),
            Some(b't') => self.parse_literal(b"true", JVal::Bool(true)),
            Some(b'f') => self.parse_literal(b"false", JVal::Bool(false)),
            Some(b'n') => self.parse_literal(b"null", JVal::Null),
            Some(b'-') | Some(b'0'..=b'9') => self.parse_number(),
            _ => Err("malformed_json"),
        }
    }

    fn parse_literal(&mut self, lit: &[u8], val: JVal) -> std::result::Result<JVal, &'static str> {
        if self.bytes[self.pos..].starts_with(lit) {
            self.pos += lit.len();
            Ok(val)
        } else {
            Err("malformed_json")
        }
    }

    fn parse_object(&mut self, depth: usize) -> std::result::Result<JVal, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("malformed_json");
        }
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        let mut seen = BTreeSet::new();
        let mut prev_key: Option<String> = None;

        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JVal::Object(entries));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err("malformed_json");
            }
            let key = self.parse_string()?;
            if !seen.insert(key.clone()) {
                self.saw_duplicate_key = true;
            }
            if let Some(ref pk) = prev_key {
                if key.as_str() < pk.as_str() {
                    self.saw_non_canonical = true;
                }
            }
            prev_key = Some(key.clone());

            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err("malformed_json");
            }
            self.pos += 1;
            let val = self.parse_value(depth)?;
            entries.push((key, val));

            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("malformed_json"),
            }
        }
        Ok(JVal::Object(entries))
    }

    fn parse_array(&mut self, depth: usize) -> std::result::Result<JVal, &'static str> {
        if depth > MAX_JSON_DEPTH {
            return Err("malformed_json");
        }
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JVal::Array(items));
        }
        loop {
            items.push(self.parse_value(depth)?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => return Err("malformed_json"),
            }
        }
        Ok(JVal::Array(items))
    }

    fn parse_string(&mut self) -> std::result::Result<String, &'static str> {
        self.pos += 1; // opening '"'
        let mut out = String::new();
        while let Some(b) = self.peek() {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                0x00..=0x1f => return Err("malformed_json"),
                b'\\' => {
                    let esc = self.peek().ok_or("malformed_json")?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => {
                            self.saw_non_canonical = true;
                            out.push('/');
                        }
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code = self.parse_hex4()?;
                            if (0xd800..=0xdbff).contains(&code) {
                                // High surrogate: require low surrogate
                                if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                    return Err("malformed_json");
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xdc00..=0xdfff).contains(&low) {
                                    return Err("malformed_json");
                                }
                                let cp = 0x10000
                                    + (((code as u32 - 0xd800) << 10) | (low as u32 - 0xdc00));
                                let ch = char::from_u32(cp).ok_or("malformed_json")?;
                                self.saw_non_canonical = true;
                                out.push(ch);
                            } else if (0xdc00..=0xdfff).contains(&code) {
                                // Lone low surrogate
                                return Err("malformed_json");
                            } else {
                                let ch = char::from_u32(code as u32).ok_or("malformed_json")?;
                                // Any \uXXXX escape for printable ASCII (incl. \u0061)
                                // or control chars with short JCS escapes is non-minimal.
                                if (0x20..=0x7e).contains(&code)
                                    || matches!(code, 0x08 | 0x09 | 0x0a | 0x0c | 0x0d)
                                {
                                    self.saw_non_canonical = true;
                                }
                                out.push(ch);
                            }
                        }
                        _ => return Err("malformed_json"),
                    }
                }
                _ if b < 0x80 => out.push(b as char),
                _ => {
                    // Decode UTF-8 sequence starting at self.pos - 1.
                    let start = self.pos - 1;
                    let tail = std::str::from_utf8(&self.bytes[start..])
                        .ok()
                        .and_then(|s| s.chars().next())
                        .ok_or("malformed_json")?;
                    self.pos = start + tail.len_utf8();
                    out.push(tail);
                }
            }
        }
        Err("malformed_json")
    }

    fn parse_hex4(&mut self) -> std::result::Result<u16, &'static str> {
        let slice = self
            .bytes
            .get(self.pos..self.pos + 4)
            .ok_or("malformed_json")?;
        self.pos += 4;
        let mut val: u16 = 0;
        for &b in slice {
            let d = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => {
                    self.saw_non_canonical = true;
                    (b - b'A' + 10) as u16
                }
                _ => return Err("malformed_json"),
            };
            val = (val << 4) | d;
        }
        Ok(val)
    }

    fn parse_number(&mut self) -> std::result::Result<JVal, &'static str> {
        let start = self.pos;
        let mut neg = false;
        if self.peek() == Some(b'-') {
            neg = true;
            self.pos += 1;
            if !matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("malformed_json");
            }
        }
        let int_start = self.pos;
        if self.peek() == Some(b'0') {
            self.pos += 1;
            if matches!(self.peek(), Some(b'0'..=b'9')) {
                return Err("malformed_json");
            }
        } else {
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
        }
        if self.pos == int_start {
            return Err("malformed_json");
        }
        let mut has_frac = false;
        let mut frac_all_zero = true;
        if self.peek() == Some(b'.') {
            has_frac = true;
            self.pos += 1;
            let frac_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                if self.peek() != Some(b'0') {
                    frac_all_zero = false;
                }
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err("malformed_json");
            }
        }
        let mut has_exp = false;
        if matches!(self.peek(), Some(b'e' | b'E')) {
            has_exp = true;
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err("malformed_json");
            }
        }

        let int_is_zero = self.bytes[int_start] == b'0' && !has_frac && !has_exp;
        if has_exp || (neg && int_is_zero) || (has_frac && frac_all_zero) {
            self.saw_non_canonical = true;
            return Ok(JVal::Float);
        }
        if has_frac {
            return Ok(JVal::Float);
        }
        if neg {
            return Ok(JVal::NegInt);
        }

        let num_str =
            std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| "malformed_json")?;
        let val = num_str.parse::<u64>().unwrap_or(u64::MAX);
        Ok(JVal::Int(val))
    }
}

/// Counts the exact number of JSON value nodes emitted by
/// [`serialize_canonical`], matching `Parser::bump_element` so builders can
/// enforce `MAX_JSON_ELEMENTS` identically to the validator.
pub(crate) fn json_element_count(sc: &PostureScorecardV1) -> usize {
    // Fixed envelope:
    // root(1) + advisory(1+3+bundle_sha256) + assessment_id(1) + completeness(1+5)
    // + correlation(1+6) + contract(1) + findings_arr(1) + generated_at_utc(1)
    // + generator(1+2) + host_context(1+3) + provenance(1+1) + ruleset_version(1)
    // + schema_version(1) + scope_limitations(1+len) + summary(1+1+band(1+4)+sev(1+5))
    let mut n: usize = 1
        + (4 + usize::from(sc.advisory.bundle_sha256.is_some()))
        + 1
        + 6
        + 7
        + 1
        + 1
        + 1
        + 3
        + 4
        + 2
        + 1
        + 1
        + (1 + sc.scope_limitations.len())
        + (2 + 5 + 6);
    if let Some(ref entries) = sc.exposure_summary {
        n = n
            .saturating_add(1)
            .saturating_add(entries.len().saturating_mul(6));
    }
    for f in &sc.findings {
        // finding obj(1) + 10 scalar fields + cve_ids(1+len) + epss(1+1)
        // + exposure(1+2+service_classes(1+len)) + priority(1+2+reasons(1+len))
        let f_nodes = 1
            + 10
            + (1 + f.cve_ids.len())
            + 2
            + (4 + f.exposure.service_classes.len())
            + (4 + f.priority.reasons.len());
        n = n.saturating_add(f_nodes);
    }
    n
}

/// Validates canonical `PostureScorecardV1` bytes per spec §5, §6, §7, §8, and §9.
///
/// Exact precedence matches spec §6.5 with zero value echo.
pub fn validate_canonical_scorecard(
    bytes: &[u8],
    opts: &ValidationOptions,
) -> std::result::Result<ValidatedScorecard, ValidationError> {
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(ValidationError::new("payload_too_large"));
    }

    // Check UTF-8 before parsing (strip BOM check happens inside Parser so BOM -> non_canonical_encoding).
    if std::str::from_utf8(bytes).is_err() {
        return Err(ValidationError::new("malformed_json"));
    }

    let mut parser = Parser::new(bytes);
    let root = parser.parse_root().map_err(ValidationError::new)?;

    let root_obj = match root {
        JVal::Object(entries) => entries,
        _ => return Err(ValidationError::new("invalid_type")),
    };

    // Build lookup map; check forbidden fields globally at every level BEFORE deeper checks
    // except contract / schema_version / ruleset_version identity checks (spec §6.5).
    let root_map: BTreeMap<&str, &JVal> = root_obj.iter().map(|(k, v)| (k.as_str(), v)).collect();

    // 1. Identity checks: unknown_contract -> unsupported_schema_version -> unsupported_ruleset_version
    match root_map.get("contract").copied() {
        Some(JVal::Str(s)) => {
            if s != CONTRACT_NAME {
                return Err(ValidationError::new("unknown_contract"));
            }
        }
        Some(_) => return Err(ValidationError::new("invalid_type")),
        None => return Err(ValidationError::new("unknown_contract")),
    }
    match root_map.get("schema_version").copied() {
        Some(JVal::Int(n)) => {
            if *n != SCHEMA_VERSION as u64 {
                return Err(ValidationError::new("unsupported_schema_version"));
            }
        }
        Some(_) => return Err(ValidationError::new("invalid_type")),
        None => return Err(ValidationError::new("unsupported_schema_version")),
    }
    let ruleset_version = match root_map.get("ruleset_version").copied() {
        Some(JVal::Str(s)) => match RulesetVersion::parse(s) {
            Some(RulesetVersion::V2) if !opts.support_v2 => {
                return Err(ValidationError::new("unsupported_ruleset_version"));
            }
            Some(rv) => rv,
            None => return Err(ValidationError::new("unsupported_ruleset_version")),
        },
        Some(_) => return Err(ValidationError::new("invalid_type")),
        None => return Err(ValidationError::new("unsupported_ruleset_version")),
    };

    // 2. Global recursive forbidden_field scan BEFORE any unknown_field check (spec §6.5).
    scan_forbidden_fields_entries(&root_obj)?;

    // 3. Object-level unknown_field allowlist checks
    check_keys_recursive(
        &root_obj,
        &[
            "advisory",
            "assessment_id",
            "completeness",
            "contract",
            "exposure_summary",
            "findings",
            "generated_at_utc",
            "generator",
            "host_context",
            "provenance",
            "ruleset_version",
            "schema_version",
            "scope_limitations",
            "summary",
        ],
    )?;

    // Check nested forbidden/unknown keys
    if let Some(JVal::Object(entries)) = root_map.get("generator").copied() {
        check_keys_recursive(entries, &["name", "version"])?;
    }
    if let Some(JVal::Object(entries)) = root_map.get("host_context").copied() {
        check_keys_recursive(entries, &["arch", "distro", "distro_version"])?;
    }
    if let Some(JVal::Object(entries)) = root_map.get("advisory").copied() {
        check_keys_recursive(
            entries,
            &[
                "bundle_sha256",
                "feed_generated_at_utc",
                "freshness",
                "source_kind",
            ],
        )?;
    }
    if let Some(JVal::Object(entries)) = root_map.get("completeness").copied() {
        check_keys_recursive(
            entries,
            &[
                "advisories_evaluated",
                "correlation",
                "enrichment_state",
                "findings_total",
                "findings_truncated",
                "packages_scanned",
            ],
        )?;
        for (k, v) in entries {
            if k == "correlation" {
                if let JVal::Object(ce) = v {
                    check_keys_recursive(
                        ce,
                        &[
                            "attempted",
                            "collection_capped",
                            "mapped_socket_owners",
                            "state",
                            "unknown_owner_sockets",
                            "unmapped_socket_owners",
                        ],
                    )?;
                }
            }
        }
    }
    if let Some(JVal::Array(items)) = root_map.get("exposure_summary").copied() {
        for item in items {
            if let JVal::Object(entries) = item {
                check_keys_recursive(
                    entries,
                    &[
                        "exposure_class",
                        "owner_known",
                        "protocol",
                        "service_class",
                        "socket_count",
                    ],
                )?;
            }
        }
    }
    if let Some(JVal::Array(items)) = root_map.get("findings").copied() {
        for item in items {
            if let JVal::Object(entries) = item {
                check_keys_recursive(
                    entries,
                    &[
                        "advisory_id",
                        "arch",
                        "confidence",
                        "cve_ids",
                        "epss",
                        "exposure",
                        "fixed_evr",
                        "installed_evr",
                        "kev",
                        "match_confidence",
                        "package_name",
                        "priority",
                        "severity",
                    ],
                )?;
                for (k, v) in entries {
                    if k == "epss" {
                        if let JVal::Object(ee) = v {
                            check_keys_recursive(ee, &["state"])?;
                        }
                    } else if k == "exposure" {
                        if let JVal::Object(ee) = v {
                            check_keys_recursive(ee, &["owner_known", "service_classes", "state"])?;
                        }
                    } else if k == "priority" {
                        if let JVal::Object(pe) = v {
                            check_keys_recursive(pe, &["band", "reasons", "validity"])?;
                        }
                    }
                }
            }
        }
    }
    if let Some(JVal::Object(entries)) = root_map.get("summary").copied() {
        check_keys_recursive(entries, &["band_counts", "has_p0", "severity_counts"])?;
        for (k, v) in entries {
            if k == "band_counts" {
                if let JVal::Object(be) = v {
                    check_keys_recursive(be, &["P0", "P1", "P2", "P3"])?;
                }
            } else if k == "severity_counts" {
                if let JVal::Object(se) = v {
                    check_keys_recursive(se, &["critical", "high", "low", "medium", "unknown"])?;
                }
            }
        }
    }
    if let Some(JVal::Object(entries)) = root_map.get("provenance").copied() {
        check_keys_recursive(entries, &["generation"])?;
    }

    // 3. Parse typed fields (invalid_type -> invalid_enum -> constraint_violation)
    let generated_at_utc = req_str(&root_map, "generated_at_utc")?;
    let gen_secs = parse_strict_utc_seconds(&generated_at_utc)
        .ok_or_else(|| ValidationError::new("constraint_violation"))?;

    let assessment_id = req_str(&root_map, "assessment_id")?;
    if !is_valid_uuid_v4(&assessment_id) {
        return Err(ValidationError::new("constraint_violation"));
    }

    let gen_map = obj_map(req_obj(&root_map, "generator")?);
    let gen_name = req_str(&gen_map, "name")?;
    if gen_name != GENERATOR_NAME {
        return Err(ValidationError::new("constraint_violation"));
    }
    let gen_version = req_str(&gen_map, "version")?;
    if !is_valid_semver_like(&gen_version) {
        return Err(ValidationError::new("constraint_violation"));
    }

    let hc_map = obj_map(req_obj(&root_map, "host_context")?);
    let distro = HostDistro::parse(&req_str(&hc_map, "distro")?)
        .ok_or_else(|| ValidationError::new("invalid_enum"))?;
    let distro_version = req_str(&hc_map, "distro_version")?;
    if !is_valid_distro_version(&distro_version) {
        return Err(ValidationError::new("constraint_violation"));
    }
    let arch = HostArch::parse(&req_str(&hc_map, "arch")?)
        .ok_or_else(|| ValidationError::new("invalid_enum"))?;

    let adv_map = obj_map(req_obj(&root_map, "advisory")?);
    let source_kind = AdvisorySourceKind::parse(&req_str(&adv_map, "source_kind")?)
        .ok_or_else(|| ValidationError::new("invalid_enum"))?;
    let feed_generated_at_utc = req_str(&adv_map, "feed_generated_at_utc")?;
    let feed_secs = parse_strict_utc_seconds(&feed_generated_at_utc)
        .ok_or_else(|| ValidationError::new("constraint_violation"))?;
    let freshness = AdvisoryFreshness::parse(&req_str(&adv_map, "freshness")?)
        .ok_or_else(|| ValidationError::new("invalid_enum"))?;
    let bundle_sha256 = match adv_map.get("bundle_sha256").copied() {
        None => None,
        Some(JVal::Str(s)) => {
            if !is_lower_sha256_hex(s) {
                return Err(ValidationError::new("constraint_violation"));
            }
            Some(s.clone())
        }
        Some(_) => return Err(ValidationError::new("invalid_type")),
    };

    let comp_map = obj_map(req_obj(&root_map, "completeness")?);
    let packages_scanned = req_bounded_u32(&comp_map, "packages_scanned", MAX_COUNT)?;
    let advisories_evaluated = req_bounded_u32(&comp_map, "advisories_evaluated", MAX_COUNT)?;
    let findings_total = req_bounded_u32(&comp_map, "findings_total", MAX_COUNT)?;
    let findings_truncated = req_bool(&comp_map, "findings_truncated")?;
    let enrichment_state = EnrichmentState::parse(&req_str(&comp_map, "enrichment_state")?)
        .ok_or_else(|| ValidationError::new("invalid_enum"))?;
    let corr_map = obj_map(req_obj(&comp_map, "correlation")?);
    let correlation = CorrelationCompleteness {
        state: CorrelationState::parse(&req_str(&corr_map, "state")?)
            .ok_or_else(|| ValidationError::new("invalid_enum"))?,
        attempted: req_bool(&corr_map, "attempted")?,
        collection_capped: req_bool(&corr_map, "collection_capped")?,
        unmapped_socket_owners: req_bounded_u32(&corr_map, "unmapped_socket_owners", MAX_COUNT)?,
        unknown_owner_sockets: req_bounded_u32(&corr_map, "unknown_owner_sockets", MAX_COUNT)?,
        mapped_socket_owners: req_bounded_u32(&corr_map, "mapped_socket_owners", MAX_COUNT)?,
    };

    let exposure_summary = match root_map.get("exposure_summary").copied() {
        None => None,
        Some(JVal::Array(items)) => {
            if items.len() > MAX_EXPOSURE_SUMMARY_ENTRIES {
                return Err(ValidationError::new("constraint_violation"));
            }
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let entries = match item {
                    JVal::Object(e) => e,
                    _ => return Err(ValidationError::new("invalid_type")),
                };
                let m = obj_map(entries);
                let protocol = SummaryProtocol::parse(&req_str(&m, "protocol")?)
                    .ok_or_else(|| ValidationError::new("invalid_enum"))?;
                let service_class = ServiceClass::parse(&req_str(&m, "service_class")?)
                    .ok_or_else(|| ValidationError::new("invalid_enum"))?;
                let exposure_class = SummaryExposureClass::parse(&req_str(&m, "exposure_class")?)
                    .ok_or_else(|| ValidationError::new("invalid_enum"))?;
                let owner_known = req_bool(&m, "owner_known")?;
                let socket_count = req_bounded_u32(&m, "socket_count", MAX_SOCKET_COUNT)?;
                if socket_count < 1 {
                    return Err(ValidationError::new("constraint_violation"));
                }
                out.push(ExposureSummaryEntry {
                    protocol,
                    service_class,
                    exposure_class,
                    owner_known,
                    socket_count,
                });
            }
            Some(out)
        }
        Some(_) => return Err(ValidationError::new("invalid_type")),
    };

    let findings_arr = req_array(&root_map, "findings")?;
    if findings_arr.len() > MAX_FINDINGS {
        return Err(ValidationError::new("constraint_violation"));
    }
    let mut findings = Vec::with_capacity(findings_arr.len());
    for item in findings_arr {
        let entries = match item {
            JVal::Object(e) => e,
            _ => return Err(ValidationError::new("invalid_type")),
        };
        let fm = obj_map(entries);
        let advisory_id = req_str(&fm, "advisory_id")?;
        if !is_valid_advisory_id(&advisory_id) {
            return Err(ValidationError::new("constraint_violation"));
        }
        let cve_arr = req_array(&fm, "cve_ids")?;
        if cve_arr.is_empty() || cve_arr.len() > MAX_CVE_IDS {
            return Err(ValidationError::new("constraint_violation"));
        }
        let mut cve_ids = Vec::with_capacity(cve_arr.len());
        let mut cve_seen = BTreeSet::new();
        for cv in cve_arr {
            let s = expect_str(cv)?;
            if !is_valid_cve_id(&s) || !cve_seen.insert(s.clone()) {
                return Err(ValidationError::new("constraint_violation"));
            }
            cve_ids.push(s);
        }
        let severity = FindingSeverity::parse(&req_str(&fm, "severity")?)
            .ok_or_else(|| ValidationError::new("invalid_enum"))?;
        let package_name = req_str(&fm, "package_name")?;
        if !is_valid_package_name(&package_name) {
            return Err(ValidationError::new("constraint_violation"));
        }
        let installed_evr = req_str(&fm, "installed_evr")?;
        if !is_valid_evr(&installed_evr) {
            return Err(ValidationError::new("constraint_violation"));
        }
        let fixed_evr = req_str(&fm, "fixed_evr")?;
        if !is_valid_evr(&fixed_evr) {
            return Err(ValidationError::new("constraint_violation"));
        }
        let f_arch = req_str(&fm, "arch")?;
        if !is_valid_arch(&f_arch) {
            return Err(ValidationError::new("constraint_violation"));
        }
        let confidence = FindingConfidence::parse(&req_str(&fm, "confidence")?)
            .ok_or_else(|| ValidationError::new("invalid_enum"))?;
        let match_confidence = FindingMatchConfidence::parse(&req_str(&fm, "match_confidence")?)
            .ok_or_else(|| ValidationError::new("invalid_enum"))?;
        let kev = KevState::parse(&req_str(&fm, "kev")?)
            .ok_or_else(|| ValidationError::new("invalid_enum"))?;

        let epss_map = obj_map(req_obj(&fm, "epss")?);
        let epss = EpssInfo {
            state: EpssState::parse(&req_str(&epss_map, "state")?)
                .ok_or_else(|| ValidationError::new("invalid_enum"))?,
        };

        let exp_map = obj_map(req_obj(&fm, "exposure")?);
        let exp_state = ExposureState::parse(&req_str(&exp_map, "state")?)
            .ok_or_else(|| ValidationError::new("invalid_enum"))?;
        if ruleset_version == RulesetVersion::V1 && exp_state == ExposureState::Private {
            return Err(ValidationError::new("constraint_violation"));
        }
        let sc_arr = req_array(&exp_map, "service_classes")?;
        if sc_arr.len() > MAX_FINDING_SERVICE_CLASSES {
            return Err(ValidationError::new("constraint_violation"));
        }
        let mut service_classes = Vec::with_capacity(sc_arr.len());
        let mut sc_seen = BTreeSet::new();
        for sv in sc_arr {
            let s = expect_str(sv)?;
            let cls =
                ServiceClass::parse(&s).ok_or_else(|| ValidationError::new("invalid_enum"))?;
            if !sc_seen.insert(cls) {
                return Err(ValidationError::new("constraint_violation"));
            }
            service_classes.push(cls);
        }
        let owner_known = req_bool(&exp_map, "owner_known")?;

        let prio_map = obj_map(req_obj(&fm, "priority")?);
        let band = PriorityBand::parse(&req_str(&prio_map, "band")?)
            .ok_or_else(|| ValidationError::new("invalid_enum"))?;
        let validity = AssessmentValidity::parse(&req_str(&prio_map, "validity")?)
            .ok_or_else(|| ValidationError::new("invalid_enum"))?;
        let reasons_arr = req_array(&prio_map, "reasons")?;
        if reasons_arr.is_empty() || reasons_arr.len() > 2 {
            return Err(ValidationError::new("constraint_violation"));
        }
        let mut reasons = Vec::with_capacity(reasons_arr.len());
        let mut r_seen = BTreeSet::new();
        for rv in reasons_arr {
            let s = expect_str(rv)?;
            let r =
                PriorityReason::parse(&s).ok_or_else(|| ValidationError::new("invalid_enum"))?;
            if ruleset_version == RulesetVersion::V1 && r == PriorityReason::PrivateExposureFloor {
                return Err(ValidationError::new("constraint_violation"));
            }
            if !r_seen.insert(r) {
                return Err(ValidationError::new("constraint_violation"));
            }
            reasons.push(r);
        }

        findings.push(ScorecardFinding {
            advisory_id,
            cve_ids,
            severity,
            package_name,
            installed_evr,
            fixed_evr,
            arch: f_arch,
            confidence,
            match_confidence,
            kev,
            epss,
            exposure: FindingExposure {
                state: exp_state,
                service_classes,
                owner_known,
            },
            priority: FindingPriority {
                band,
                validity,
                reasons,
            },
        });
    }

    let sum_map = obj_map(req_obj(&root_map, "summary")?);
    let bc_map = obj_map(req_obj(&sum_map, "band_counts")?);
    let band_counts = BandCounts {
        p0: req_bounded_u32(&bc_map, "P0", MAX_COUNT)?,
        p1: req_bounded_u32(&bc_map, "P1", MAX_COUNT)?,
        p2: req_bounded_u32(&bc_map, "P2", MAX_COUNT)?,
        p3: req_bounded_u32(&bc_map, "P3", MAX_COUNT)?,
    };
    let sc_map = obj_map(req_obj(&sum_map, "severity_counts")?);
    let severity_counts = SeverityCounts {
        critical: req_bounded_u32(&sc_map, "critical", MAX_COUNT)?,
        high: req_bounded_u32(&sc_map, "high", MAX_COUNT)?,
        medium: req_bounded_u32(&sc_map, "medium", MAX_COUNT)?,
        low: req_bounded_u32(&sc_map, "low", MAX_COUNT)?,
        unknown: req_bounded_u32(&sc_map, "unknown", MAX_COUNT)?,
    };
    let has_p0 = req_bool(&sum_map, "has_p0")?;
    let summary = ScorecardSummary {
        band_counts,
        severity_counts,
        has_p0,
    };

    let lim_arr = req_array(&root_map, "scope_limitations")?;
    let mut scope_limitations = Vec::with_capacity(lim_arr.len());
    for lv in lim_arr {
        let s = expect_str(lv)?;
        if !REQUIRED_SCOPE_LIMITATIONS.contains(&s.as_str()) {
            return Err(ValidationError::new("invalid_enum"));
        }
        scope_limitations.push(s);
    }

    let prov_map = obj_map(req_obj(&root_map, "provenance")?);
    let generation = GenerationSource::parse(&req_str(&prov_map, "generation")?)
        .ok_or_else(|| ValidationError::new("invalid_enum"))?;

    let scorecard = PostureScorecardV1 {
        contract: CONTRACT_NAME.to_owned(),
        schema_version: SCHEMA_VERSION,
        ruleset_version,
        generated_at_utc,
        assessment_id,
        generator: GeneratorInfo {
            name: gen_name,
            version: gen_version,
        },
        host_context: HostContext {
            distro,
            distro_version,
            arch,
        },
        advisory: AdvisoryMeta {
            source_kind,
            feed_generated_at_utc,
            freshness,
            bundle_sha256,
        },
        completeness: Completeness {
            packages_scanned,
            advisories_evaluated,
            findings_total,
            findings_truncated,
            enrichment_state,
            correlation,
        },
        exposure_summary,
        findings,
        summary,
        scope_limitations,
        provenance: Provenance { generation },
    };

    // 4. Semantic invariants (spec §6.3, §7, §8)
    validate_semantics(&scorecard, gen_secs, feed_secs, opts)?;

    // 5. Workflow checks (spec §6.3, §6.5, D-029-08, D-029-11)
    if opts.mode == ScorecardMode::Audit && scorecard.completeness.findings_truncated {
        return Err(ValidationError::new("incomplete_evidence_not_accepted"));
    }
    if opts.mode == ScorecardMode::Audit
        && scorecard.advisory.freshness == AdvisoryFreshness::StaleOverride
        && !opts.allow_stale
    {
        return Err(ValidationError::new("stale_evidence_not_accepted"));
    }
    if let Some(now_secs) = opts.now_utc_secs {
        if opts.check_evidence_age && now_secs.saturating_sub(gen_secs) > MAX_EVIDENCE_AGE_SECS {
            return Err(ValidationError::new("evidence_too_old"));
        }
    }

    let scorecard_sha256 = sha256_hex(bytes);
    let evidence_completeness = derive_evidence_completeness(&scorecard);
    let advisory_provenance =
        derive_advisory_provenance(&scorecard, opts.trusted_manifest_sha256.as_deref());

    Ok(ValidatedScorecard {
        scorecard,
        scorecard_sha256,
        evidence_completeness,
        advisory_provenance,
    })
}

fn validate_semantics(
    sc: &PostureScorecardV1,
    gen_secs: i64,
    feed_secs: i64,
    opts: &ValidationOptions,
) -> std::result::Result<(), ValidationError> {
    let err = || ValidationError::new("semantic_inconsistency");

    // Future clock skew > 24h is semantic_inconsistency (precedes workflow checks, spec §6.5).
    if let Some(now_secs) = opts.now_utc_secs {
        if gen_secs.saturating_sub(now_secs) > crate::vuln::MAX_FUTURE_SKEW_SECS {
            return Err(err());
        }
    }

    // Exact 6 scope_limitations in required order.
    if sc.scope_limitations.len() != REQUIRED_SCOPE_LIMITATIONS.len()
        || sc
            .scope_limitations
            .iter()
            .zip(REQUIRED_SCOPE_LIMITATIONS.iter())
            .any(|(a, b)| a.as_str() != *b)
    {
        return Err(err());
    }

    // Recompute freshness.
    let expected_freshness = compute_freshness(feed_secs, gen_secs).map_err(|_| err())?;
    if sc.advisory.freshness != expected_freshness {
        return Err(err());
    }

    // findings_truncated <-> findings_total
    let len_u32 = u32::try_from(sc.findings.len()).map_err(|_| err())?;
    if sc.completeness.findings_truncated {
        if sc.completeness.findings_total <= len_u32 {
            return Err(err());
        }
    } else if sc.completeness.findings_total != len_u32 {
        return Err(err());
    }

    // Correlation state/attempted/counter invariants (spec §8).
    let corr = &sc.completeness.correlation;
    match corr.state {
        CorrelationState::Disabled => {
            if corr.attempted
                || corr.collection_capped
                || corr.unmapped_socket_owners != 0
                || corr.unknown_owner_sockets != 0
                || corr.mapped_socket_owners != 0
            {
                return Err(err());
            }
        }
        CorrelationState::Partial => {
            if !corr.attempted
                || (corr.unmapped_socket_owners == 0
                    && corr.unknown_owner_sockets == 0
                    && !corr.collection_capped)
            {
                return Err(err());
            }
        }
        CorrelationState::Complete => {
            if !corr.attempted
                || corr.collection_capped
                || corr.unmapped_socket_owners != 0
                || corr.unknown_owner_sockets != 0
            {
                return Err(err());
            }
        }
        CorrelationState::Unknown => {}
    }

    // exposure_summary uniqueness, ordering, and reconciliation equations (spec §5.6).
    let mut summary_classes = BTreeSet::new();
    if let Some(ref entries) = sc.exposure_summary {
        let mut prev_tuple = None;
        let mut unknown_owner_sum: u64 = 0;
        for e in entries {
            let tuple = (e.protocol, e.service_class, e.exposure_class, e.owner_known);
            if let Some(pt) = prev_tuple {
                if tuple <= pt {
                    return Err(err());
                }
            }
            prev_tuple = Some(tuple);
            summary_classes.insert(e.service_class);
            if !e.owner_known {
                unknown_owner_sum = unknown_owner_sum.saturating_add(e.socket_count as u64);
            }
        }
        if corr.attempted && unknown_owner_sum != corr.unknown_owner_sockets as u64 {
            return Err(err());
        }
    }

    // Findings ordering, uniqueness, cross-field invariants, priority recomputation.
    let mut prev_key: Option<(&str, &str, &str, &str)> = None;
    for f in &sc.findings {
        let key = (
            f.advisory_id.as_str(),
            f.package_name.as_str(),
            f.installed_evr.as_str(),
            f.arch.as_str(),
        );
        if let Some(pk) = prev_key {
            if key <= pk {
                return Err(err());
            }
        }
        prev_key = Some(key);

        // cve_ids strictly sorted
        if f.cve_ids.windows(2).any(|w| w[0] >= w[1]) {
            return Err(err());
        }
        // service_classes strictly sorted
        if f.exposure.service_classes.windows(2).any(|w| w[0] >= w[1]) {
            return Err(err());
        }

        // service_classes empty iff state is none or unknown
        let empty_expected = matches!(
            f.exposure.state,
            ExposureState::None | ExposureState::Unknown
        );
        if empty_expected != f.exposure.service_classes.is_empty() {
            return Err(err());
        }

        // exposure_summary consistency when present
        if sc.exposure_summary.is_some() {
            for cls in &f.exposure.service_classes {
                if !summary_classes.contains(cls) {
                    return Err(err());
                }
            }
        }

        // Correlation cross-field invariants
        if corr.state == CorrelationState::Disabled
            && (f.exposure.state != ExposureState::Unknown
                || f.match_confidence != FindingMatchConfidence::Unknown)
        {
            return Err(err());
        }
        if corr.state == CorrelationState::Complete
            && (f.exposure.state == ExposureState::Unknown
                || (f.exposure.state != ExposureState::None && !f.exposure.owner_known))
        {
            return Err(err());
        }
        if f.exposure.state == ExposureState::None
            && (corr.state != CorrelationState::Complete
                || f.match_confidence != FindingMatchConfidence::NotApplicable)
        {
            return Err(err());
        }
        if f.match_confidence == FindingMatchConfidence::ExactExecutableRpm
            && matches!(
                f.exposure.state,
                ExposureState::None | ExposureState::Unknown
            )
        {
            return Err(err());
        }
        if empty_expected && f.exposure.owner_known {
            return Err(err());
        }

        // Enrichment vs KEV invariants
        if sc.completeness.enrichment_state == EnrichmentState::NotProvided
            && f.kev != KevState::Unknown
        {
            return Err(err());
        }
        if sc.completeness.enrichment_state == EnrichmentState::Provided
            && f.kev == KevState::Unknown
        {
            return Err(err());
        }
        if sc.completeness.enrichment_state == EnrichmentState::Unknown && f.kev == KevState::False
        {
            return Err(err());
        }

        // Recompute priority strictly
        let expected_prio = classify_priority(
            sc.ruleset_version,
            &PriorityInput {
                severity: f.severity,
                kev: f.kev,
                exposure: f.exposure.state,
                correlation: corr.state,
                freshness: sc.advisory.freshness,
                confidence: f.confidence,
                match_confidence: f.match_confidence,
            },
        )
        .map_err(|_| ValidationError::new("constraint_violation"))?;

        if f.priority.band != expected_prio.band
            || f.priority.validity != expected_prio.validity
            || f.priority.reasons != expected_prio.reasons
        {
            return Err(err());
        }
    }

    // Recompute summary
    let expected_summary = compute_summary(&sc.findings);
    if sc.summary != expected_summary {
        return Err(err());
    }

    Ok(())
}

fn scan_forbidden_fields(val: &JVal) -> std::result::Result<(), ValidationError> {
    match val {
        JVal::Object(entries) => scan_forbidden_fields_entries(entries),
        JVal::Array(items) => {
            for item in items {
                scan_forbidden_fields(item)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

fn scan_forbidden_fields_entries(
    entries: &[(String, JVal)],
) -> std::result::Result<(), ValidationError> {
    for (k, v) in entries {
        if FORBIDDEN_FIELDS.contains(&k.as_str()) {
            return Err(ValidationError::new("forbidden_field"));
        }
        scan_forbidden_fields(v)?;
    }
    Ok(())
}

fn check_keys_recursive(
    entries: &[(String, JVal)],
    allowed: &[&str],
) -> std::result::Result<(), ValidationError> {
    for (k, _) in entries {
        if FORBIDDEN_FIELDS.contains(&k.as_str()) {
            return Err(ValidationError::new("forbidden_field"));
        }
    }
    for (k, _) in entries {
        if !allowed.contains(&k.as_str()) {
            return Err(ValidationError::new("unknown_field"));
        }
    }
    Ok(())
}

fn obj_map(entries: &[(String, JVal)]) -> BTreeMap<&str, &JVal> {
    entries.iter().map(|(k, v)| (k.as_str(), v)).collect()
}

fn req_str(map: &BTreeMap<&str, &JVal>, key: &str) -> std::result::Result<String, ValidationError> {
    match map.get(key).copied() {
        Some(JVal::Str(s)) => {
            if !s.is_ascii() || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(ValidationError::new("constraint_violation"));
            }
            Ok(s.clone())
        }
        _ => Err(ValidationError::new("invalid_type")),
    }
}

fn expect_str(val: &JVal) -> std::result::Result<String, ValidationError> {
    match val {
        JVal::Str(s) => {
            if !s.is_ascii() || s.bytes().any(|b| b < 0x20 || b == 0x7f) {
                return Err(ValidationError::new("constraint_violation"));
            }
            Ok(s.clone())
        }
        _ => Err(ValidationError::new("invalid_type")),
    }
}

fn req_bool(map: &BTreeMap<&str, &JVal>, key: &str) -> std::result::Result<bool, ValidationError> {
    match map.get(key).copied() {
        Some(JVal::Bool(b)) => Ok(*b),
        _ => Err(ValidationError::new("invalid_type")),
    }
}

fn req_bounded_u32(
    map: &BTreeMap<&str, &JVal>,
    key: &str,
    max: u32,
) -> std::result::Result<u32, ValidationError> {
    match map.get(key).copied() {
        Some(JVal::Int(n)) => {
            let v = u32::try_from(*n).map_err(|_| ValidationError::new("constraint_violation"))?;
            if v > max {
                return Err(ValidationError::new("constraint_violation"));
            }
            Ok(v)
        }
        Some(JVal::NegInt) => Err(ValidationError::new("constraint_violation")),
        _ => Err(ValidationError::new("invalid_type")),
    }
}

fn req_obj<'a>(
    map: &'a BTreeMap<&'a str, &'a JVal>,
    key: &str,
) -> std::result::Result<&'a [(String, JVal)], ValidationError> {
    match map.get(key).copied() {
        Some(JVal::Object(entries)) => Ok(entries.as_slice()),
        _ => Err(ValidationError::new("invalid_type")),
    }
}

fn req_array<'a>(
    map: &'a BTreeMap<&'a str, &'a JVal>,
    key: &str,
) -> std::result::Result<&'a [JVal], ValidationError> {
    match map.get(key).copied() {
        Some(JVal::Array(items)) => Ok(items.as_slice()),
        _ => Err(ValidationError::new("invalid_type")),
    }
}

fn is_valid_semver_like(s: &str) -> bool {
    if s.is_empty() || s.len() > 32 {
        return false;
    }
    let (main, pre) = match s.find(['-', '.']) {
        Some(_) => {
            let mut parts = s.splitn(3, '.');
            let (Some(a), Some(b), Some(rest)) = (parts.next(), parts.next(), parts.next()) else {
                return false;
            };
            if a.is_empty()
                || b.is_empty()
                || !a.bytes().all(|c| c.is_ascii_digit())
                || !b.bytes().all(|c| c.is_ascii_digit())
            {
                return false;
            }
            match rest.find(['-', '.']) {
                Some(idx) => {
                    let patch = &rest[..idx];
                    let suffix = &rest[idx + 1..];
                    (patch, Some(suffix))
                }
                None => (rest, None),
            }
        }
        None => return false,
    };
    if main.is_empty() || !main.bytes().all(|c| c.is_ascii_digit()) {
        return false;
    }
    match pre {
        None => true,
        Some(p) => {
            !p.is_empty()
                && p.bytes()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'-'))
        }
    }
}

fn is_valid_advisory_id(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'-'))
}

fn is_valid_cve_id(s: &str) -> bool {
    let Some(rest) = s.strip_prefix("CVE-") else {
        return false;
    };
    let mut parts = rest.split('-');
    let (Some(year), Some(seq), None) = (parts.next(), parts.next(), parts.next()) else {
        return false;
    };
    year.len() == 4
        && year.bytes().all(|c| c.is_ascii_digit())
        && seq.len() >= 4
        && seq.bytes().all(|c| c.is_ascii_digit())
        && s.len() <= 32
}

fn is_valid_package_name(s: &str) -> bool {
    let b = s.as_bytes();
    !b.is_empty()
        && b.len() <= 128
        && b[0].is_ascii_alphanumeric()
        && b[1..]
            .iter()
            .all(|&c| c.is_ascii_alphanumeric() || matches!(c, b'.' | b'_' | b'+' | b'-'))
}

fn is_valid_evr(s: &str) -> bool {
    let b = s.as_bytes();
    if b.is_empty() || b.len() > 128 || !b[0].is_ascii_alphanumeric() {
        return false;
    }
    let mut colons = 0u8;
    for &c in &b[1..] {
        if c == b':' {
            colons += 1;
            if colons > 1 {
                return false;
            }
        } else if !(c.is_ascii_alphanumeric()
            || matches!(c, b'.' | b'_' | b'~' | b'^' | b'+' | b'-'))
        {
            return false;
        }
    }
    true
}

fn is_valid_arch(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 16
        && s.bytes()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'_')
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_valid_scorecard() -> PostureScorecardV1 {
        PostureScorecardV1 {
            contract: CONTRACT_NAME.to_owned(),
            schema_version: SCHEMA_VERSION,
            ruleset_version: RulesetVersion::V1,
            generated_at_utc: "2026-12-20T10:00:00Z".to_owned(),
            assessment_id: "550e8400-e29b-41d4-a716-446655440000".to_owned(),
            generator: GeneratorInfo {
                name: GENERATOR_NAME.to_owned(),
                version: "0.1.0".to_owned(),
            },
            host_context: HostContext {
                distro: HostDistro::Fedora,
                distro_version: "44".to_owned(),
                arch: HostArch::X86_64,
            },
            advisory: AdvisoryMeta {
                source_kind: AdvisorySourceKind::DistroFeed,
                feed_generated_at_utc: "2026-12-19T10:00:00Z".to_owned(),
                freshness: AdvisoryFreshness::Fresh,
                bundle_sha256: Some("a".repeat(64)),
            },
            completeness: Completeness {
                packages_scanned: 100,
                advisories_evaluated: 50,
                findings_total: 1,
                findings_truncated: false,
                enrichment_state: EnrichmentState::Provided,
                correlation: CorrelationCompleteness {
                    state: CorrelationState::Complete,
                    attempted: true,
                    collection_capped: false,
                    unmapped_socket_owners: 0,
                    unknown_owner_sockets: 0,
                    mapped_socket_owners: 2,
                },
            },
            exposure_summary: None,
            findings: vec![ScorecardFinding {
                advisory_id: "FEDORA-2026-0001".to_owned(),
                cve_ids: vec!["CVE-2026-0001".to_owned()],
                severity: FindingSeverity::Medium,
                package_name: "openssl".to_owned(),
                installed_evr: "3.2.1-1.fc44".to_owned(),
                fixed_evr: "3.2.2-1.fc44".to_owned(),
                arch: "x86_64".to_owned(),
                confidence: FindingConfidence::ExactDistroEvr,
                match_confidence: FindingMatchConfidence::NotApplicable,
                kev: KevState::False,
                epss: EpssInfo {
                    state: EpssState::NotProvided,
                },
                exposure: FindingExposure {
                    state: ExposureState::None,
                    service_classes: Vec::new(),
                    owner_known: false,
                },
                priority: FindingPriority {
                    band: PriorityBand::P3,
                    validity: AssessmentValidity::Valid,
                    reasons: vec![PriorityReason::CompleteEvidenceLowMedium],
                },
            }],
            summary: ScorecardSummary {
                band_counts: BandCounts {
                    p0: 0,
                    p1: 0,
                    p2: 0,
                    p3: 1,
                },
                severity_counts: SeverityCounts {
                    critical: 0,
                    high: 0,
                    medium: 1,
                    low: 0,
                    unknown: 0,
                },
                has_p0: false,
            },
            scope_limitations: REQUIRED_SCOPE_LIMITATIONS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            provenance: Provenance {
                generation: GenerationSource::LocalCli,
            },
        }
    }

    #[test]
    fn canonical_round_trip_and_non_canonical_rejected() {
        let sc = sample_valid_scorecard();
        let json = serialize_canonical(&sc).expect("serialize");
        assert!(!json.ends_with('\n'));
        let opts = ValidationOptions {
            now_utc_secs: parse_strict_utc_seconds("2026-12-20T12:00:00Z"),
            trusted_manifest_sha256: Some("a".repeat(64)),
            ..ValidationOptions::default()
        };
        let validated = validate_canonical_scorecard(json.as_bytes(), &opts).expect("valid");
        assert_eq!(
            validated.evidence_completeness,
            EvidenceCompleteness::Complete
        );
        assert_eq!(validated.advisory_provenance, AdvisoryProvenance::Verified);
        assert_eq!(
            serialize_canonical(&validated.scorecard).expect("reserialize"),
            json
        );

        // Trailing newline rejected
        let with_nl = format!("{json}\n");
        assert_eq!(
            validate_canonical_scorecard(with_nl.as_bytes(), &opts)
                .unwrap_err()
                .code,
            "non_canonical_encoding"
        );
        // Escape \u0061 rejected
        let escaped = json.replacen("contract", "c\\u006fntract", 1);
        assert_eq!(
            validate_canonical_scorecard(escaped.as_bytes(), &opts)
                .unwrap_err()
                .code,
            "non_canonical_encoding"
        );
    }

    #[test]
    fn validation_errors_precedence_and_zero_value_echo() {
        let sc = sample_valid_scorecard();
        let json = serialize_canonical(&sc).expect("serialize");
        let opts = ValidationOptions::default();

        // Duplicate decoded key (escape-equivalent) -> duplicate_field BEFORE non_canonical_encoding
        let dup = format!("{{\"a\":1,\"\\u0061\":2,{}", &json[1..]);
        assert_eq!(
            validate_canonical_scorecard(dup.as_bytes(), &opts)
                .unwrap_err()
                .code,
            "duplicate_field"
        );

        // Forbidden field in canonical key order -> forbidden_field with zero value echo
        let secret = "super-secret-host.internal";
        let forbidden = json.replacen(
            ",\"provenance\":",
            &format!(",\"hostname\":\"{secret}\",\"provenance\":"),
            1,
        );
        let err = validate_canonical_scorecard(forbidden.as_bytes(), &opts).unwrap_err();
        assert_eq!(err.code, "forbidden_field");
        assert!(!err.code.contains(secret));
    }

    #[test]
    fn invariants_owner_known_enrichment_freshness_and_private_v1() {
        let opts = ValidationOptions {
            now_utc_secs: parse_strict_utc_seconds("2026-12-20T12:00:00Z"),
            ..ValidationOptions::default()
        };

        // owner_known true when state == none
        let mut sc = sample_valid_scorecard();
        sc.findings[0].exposure.owner_known = true;
        let json = serialize_canonical(&sc).expect("serialize");
        assert_eq!(
            validate_canonical_scorecard(json.as_bytes(), &opts)
                .unwrap_err()
                .code,
            "semantic_inconsistency"
        );

        // enrichment_state = unknown forbids kev = false
        let mut sc2 = sample_valid_scorecard();
        sc2.completeness.enrichment_state = EnrichmentState::Unknown;
        let json2 = serialize_canonical(&sc2).expect("serialize");
        assert_eq!(
            validate_canonical_scorecard(json2.as_bytes(), &opts)
                .unwrap_err()
                .code,
            "semantic_inconsistency"
        );

        // private under v1 -> constraint_violation
        let mut sc3 = sample_valid_scorecard();
        sc3.findings[0].exposure.state = ExposureState::Private;
        sc3.findings[0].exposure.service_classes = vec![ServiceClass::Https];
        sc3.findings[0].exposure.owner_known = true;
        sc3.findings[0].match_confidence = FindingMatchConfidence::ExactExecutableRpm;
        let json3 = serialize_canonical(&sc3).expect("serialize");
        assert_eq!(
            validate_canonical_scorecard(json3.as_bytes(), &opts)
                .unwrap_err()
                .code,
            "constraint_violation"
        );
    }

    #[test]
    fn review_fixes_nested_forbidden_escapes_semver_and_disabled_summary() {
        let opts = ValidationOptions {
            now_utc_secs: parse_strict_utc_seconds("2026-12-20T12:00:00Z"),
            ..ValidationOptions::default()
        };
        let sc = sample_valid_scorecard();
        let json = serialize_canonical(&sc).expect("serialize");

        // 1. Top-level unknown field (in sorted key order) + nested forbidden field -> forbidden_field wins
        let nested_forbidden = json.replacen(
            "\"findings\":",
            "\"extra_obj\":{\"hostname\":\"db-01\"},\"findings\":",
            1,
        );
        assert_eq!(
            validate_canonical_scorecard(nested_forbidden.as_bytes(), &opts)
                .unwrap_err()
                .code,
            "forbidden_field"
        );

        // 2. Non-minimal control escape (\u000a) and uppercase hex (\u000B)
        let ctrl_nl = json.replacen("\"openssl\"", "\"open\\u000assl\"", 1);
        assert_eq!(
            validate_canonical_scorecard(ctrl_nl.as_bytes(), &opts)
                .unwrap_err()
                .code,
            "non_canonical_encoding"
        );
        let upper_hex = json.replacen("\"openssl\"", "\"open\\u000Bssl\"", 1);
        assert_eq!(
            validate_canonical_scorecard(upper_hex.as_bytes(), &opts)
                .unwrap_err()
                .code,
            "non_canonical_encoding"
        );

        // 3. semver_like matches spec §5.2: '+' rejected, '.' suffix accepted
        let mut sc_plus = sample_valid_scorecard();
        sc_plus.generator.version = "0.1.0+build".to_owned();
        let j_plus = serialize_canonical(&sc_plus).expect("ser");
        assert_eq!(
            validate_canonical_scorecard(j_plus.as_bytes(), &opts)
                .unwrap_err()
                .code,
            "constraint_violation"
        );
        let mut sc_dot = sample_valid_scorecard();
        sc_dot.generator.version = "0.1.0.1".to_owned();
        let j_dot = serialize_canonical(&sc_dot).expect("ser");
        validate_canonical_scorecard(j_dot.as_bytes(), &opts).expect("dot suffix ok");

        // 4. exposure_summary with owner_known=false allowed when correlation is disabled
        let mut sc_dis = sample_valid_scorecard();
        sc_dis.completeness.correlation = CorrelationCompleteness {
            state: CorrelationState::Disabled,
            attempted: false,
            collection_capped: false,
            unmapped_socket_owners: 0,
            unknown_owner_sockets: 0,
            mapped_socket_owners: 0,
        };
        sc_dis.completeness.enrichment_state = EnrichmentState::NotProvided;
        sc_dis.exposure_summary = Some(vec![ExposureSummaryEntry {
            protocol: SummaryProtocol::Tcp4,
            service_class: ServiceClass::Ssh,
            exposure_class: SummaryExposureClass::Any,
            owner_known: false,
            socket_count: 1,
        }]);
        sc_dis.findings[0].exposure = FindingExposure {
            state: ExposureState::Unknown,
            service_classes: Vec::new(),
            owner_known: false,
        };
        sc_dis.findings[0].match_confidence = FindingMatchConfidence::Unknown;
        sc_dis.findings[0].kev = KevState::Unknown;
        sc_dis.findings[0].priority = FindingPriority {
            band: PriorityBand::P2,
            validity: AssessmentValidity::Valid,
            reasons: vec![PriorityReason::CorrelationIncomplete],
        };
        sc_dis.summary = compute_summary(&sc_dis.findings);
        let j_dis = serialize_canonical(&sc_dis).expect("ser disabled");
        validate_canonical_scorecard(j_dis.as_bytes(), &opts)
            .expect("disabled exposure_summary accepted");
    }

    #[test]
    fn pass2_clock_skew_precedence_numbers_and_provided_kev() {
        let sc = sample_valid_scorecard();
        let json = serialize_canonical(&sc).expect("serialize");
        let base_opts = ValidationOptions {
            now_utc_secs: parse_strict_utc_seconds("2026-12-20T12:00:00Z"),
            ..ValidationOptions::default()
        };

        // 1. Future skew (>24h) + findings_truncated -> semantic_inconsistency precedes workflow
        let mut sc_skew = sample_valid_scorecard();
        sc_skew.generated_at_utc = "2026-12-22T12:00:00Z".to_owned();
        sc_skew.completeness.findings_truncated = true;
        sc_skew.completeness.findings_total = 2;
        let j_skew = serialize_canonical(&sc_skew).expect("ser skew");
        assert_eq!(
            validate_canonical_scorecard(j_skew.as_bytes(), &base_opts)
                .unwrap_err()
                .code,
            "semantic_inconsistency"
        );

        // 2. Number taxonomy: 1.5 -> invalid_type, -1 -> constraint_violation, -0/1.0/1e2 -> non_canonical_encoding
        let f_15 = json.replacen("\"packages_scanned\":100", "\"packages_scanned\":1.5", 1);
        assert_eq!(
            validate_canonical_scorecard(f_15.as_bytes(), &base_opts)
                .unwrap_err()
                .code,
            "invalid_type"
        );
        let f_neg = json.replacen("\"packages_scanned\":100", "\"packages_scanned\":-1", 1);
        assert_eq!(
            validate_canonical_scorecard(f_neg.as_bytes(), &base_opts)
                .unwrap_err()
                .code,
            "constraint_violation"
        );
        for non_canon in ["-0", "1.0", "1e2"] {
            let bad = json.replacen(
                "\"packages_scanned\":100",
                &format!("\"packages_scanned\":{non_canon}"),
                1,
            );
            assert_eq!(
                validate_canonical_scorecard(bad.as_bytes(), &base_opts)
                    .unwrap_err()
                    .code,
                "non_canonical_encoding",
                "expected non_canonical_encoding for {non_canon}"
            );
        }

        // 3. enrichment_state=provided forbids kev=unknown
        let mut sc_kev = sample_valid_scorecard();
        sc_kev.findings[0].kev = KevState::Unknown;
        sc_kev.findings[0].priority = FindingPriority {
            band: PriorityBand::P2,
            validity: AssessmentValidity::Valid,
            reasons: vec![PriorityReason::IncompleteOrUnknownEvidence],
        };
        sc_kev.summary = compute_summary(&sc_kev.findings);
        let j_kev = serialize_canonical(&sc_kev).expect("ser kev");
        assert_eq!(
            validate_canonical_scorecard(j_kev.as_bytes(), &base_opts)
                .unwrap_err()
                .code,
            "semantic_inconsistency"
        );
    }
}
