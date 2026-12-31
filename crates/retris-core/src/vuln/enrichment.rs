//! Optional local KEV/EPSS vulnerability enrichment parser (TASK-019).
//!
//! Pure, bounded, offline-only JSON/YAML parsing via `serde` + `serde-saphyr`.
//! Never computes an uncalibrated composite numeric risk score (`D-016-05`).

use std::collections::BTreeMap;

use serde::Deserialize;

use crate::error::{Error, Result};
use crate::vuln::advisory::parse_rfc3339_utc;

/// Expected schema version for local enrichment bundles.
pub const ENRICHMENT_SCHEMA_VERSION: u32 = 1;
/// Maximum byte size accepted for a local enrichment file (16 MiB).
pub const MAX_ENRICHMENT_BYTES: usize = 16 * 1024 * 1024;
/// Maximum enrichment records accepted in one bundle.
pub const MAX_ENRICHMENT_RECORDS: usize = 100_000;

/// Validated enrichment record keyed by CVE identifier.
#[derive(Debug, Clone, PartialEq)]
pub struct EnrichmentRecord {
    pub cve_id: String,
    pub kev: bool,
    pub epss: Option<f64>,
}

#[derive(Debug, Deserialize)]
struct RawEnrichmentBundle {
    schema_version: u32,
    source: String,
    generated_at_utc: String,
    entries: Vec<RawEnrichmentEntry>,
}

#[derive(Debug, Deserialize)]
struct RawEnrichmentEntry {
    cve_id: String,
    kev: bool,
    #[serde(default)]
    epss: Option<f64>,
}

/// Parses and validates an offline `schema_version: 1` KEV/EPSS enrichment file
/// (JSON or YAML) into a deterministic `cve_id -> EnrichmentRecord` map.
pub fn parse_enrichment_bundle(bytes: &[u8]) -> Result<BTreeMap<String, EnrichmentRecord>> {
    if bytes.len() > MAX_ENRICHMENT_BYTES {
        return Err(Error::internal(
            "enrichment file exceeds maximum allowed size",
        ));
    }
    std::str::from_utf8(bytes)
        .map_err(|_| Error::internal("enrichment file is not valid utf-8"))?;

    let raw: RawEnrichmentBundle =
        if bytes.iter().find(|b| !b.is_ascii_whitespace()) == Some(&b'{') {
            serde_json::from_slice(bytes).or_else(|_| crate::yaml::from_yaml_slice(bytes))
        } else {
            crate::yaml::from_yaml_slice(bytes)
        }
        .map_err(|_| Error::internal("malformed enrichment bundle"))?;

    if raw.schema_version != ENRICHMENT_SCHEMA_VERSION {
        return Err(Error::internal("unsupported enrichment schema_version"));
    }
    if raw.source.trim().is_empty() {
        return Err(Error::internal(
            "enrichment bundle source must not be empty",
        ));
    }
    let _ = parse_rfc3339_utc(raw.generated_at_utc.trim())
        .map_err(|_| Error::internal("invalid enrichment generated_at_utc timestamp"))?;

    if raw.entries.len() > MAX_ENRICHMENT_RECORDS {
        return Err(Error::internal("enrichment entries exceed maximum count"));
    }

    let mut out: BTreeMap<String, EnrichmentRecord> = BTreeMap::new();
    for entry in raw.entries {
        let cve_id = entry.cve_id.trim();
        if cve_id.is_empty() {
            return Err(Error::internal("enrichment entry cve_id must not be empty"));
        }
        if let Some(score) = entry.epss {
            if !score.is_finite() || !(0.0..=1.0).contains(&score) {
                return Err(Error::internal(
                    "enrichment entry epss must be finite within 0.0..=1.0",
                ));
            }
        }
        out.entry(cve_id.to_owned())
            .and_modify(|existing| {
                existing.kev |= entry.kev;
                existing.epss = match (existing.epss, entry.epss) {
                    (Some(a), Some(b)) => Some(a.max(b)),
                    (Some(a), None) => Some(a),
                    (None, Some(b)) => Some(b),
                    (None, None) => None,
                };
            })
            .or_insert_with(|| EnrichmentRecord {
                cve_id: cve_id.to_owned(),
                kev: entry.kev,
                epss: entry.epss,
            });
    }

    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_valid_json_enrichment() {
        let json = br#"{
            "schema_version": 1,
            "source": "cisa-kev-epss-local",
            "generated_at_utc": "2026-12-13T00:00:00Z",
            "entries": [
                {"cve_id": "CVE-2026-0001", "kev": true, "epss": 0.9125},
                {"cve_id": "CVE-2026-0002", "kev": false}
            ]
        }"#;
        let map = parse_enrichment_bundle(json).expect("valid json");
        assert_eq!(map.len(), 2);
        let r1 = map.get("CVE-2026-0001").expect("r1");
        assert!(r1.kev);
        assert_eq!(r1.epss, Some(0.9125));
        let r2 = map.get("CVE-2026-0002").expect("r2");
        assert!(!r2.kev);
        assert_eq!(r2.epss, None);
    }

    #[test]
    fn parses_valid_yaml_enrichment() {
        let yaml = b"
schema_version: 1
source: local-mirror
generated_at_utc: '2026-12-13T01:02:03Z'
entries:
  - cve_id: CVE-2026-1111
    kev: false
    epss: 0.0
";
        let map = parse_enrichment_bundle(yaml).expect("valid yaml");
        assert_eq!(map["CVE-2026-1111"].epss, Some(0.0));
    }

    #[test]
    fn enforces_strict_yaml_boolean_lexemes_for_kev() {
        for value in ["true", "True", "TRUE", "false", "False", "FALSE"] {
            let yaml = format!(
                "schema_version: 1\nsource: local\ngenerated_at_utc: '2026-12-13T00:00:00Z'\nentries:\n  - cve_id: CVE-2026-0001\n    kev: {value}\n"
            );
            assert!(
                parse_enrichment_bundle(yaml.as_bytes()).is_ok(),
                "rejected {value}"
            );
        }
        for value in ["yes", "on", "'true'", "1", "null"] {
            let yaml = format!(
                "schema_version: 1\nsource: local\ngenerated_at_utc: '2026-12-13T00:00:00Z'\nentries:\n  - cve_id: CVE-2026-0001\n    kev: {value}\n"
            );
            assert!(
                parse_enrichment_bundle(yaml.as_bytes()).is_err(),
                "accepted {value}"
            );
        }
    }

    #[test]
    fn rejects_wrong_schema_version() {
        let json = br#"{
            "schema_version": 2,
            "source": "local",
            "generated_at_utc": "2026-12-13T00:00:00Z",
            "entries": []
        }"#;
        assert!(parse_enrichment_bundle(json).is_err());
    }

    #[test]
    fn rejects_oversized_enrichment() {
        let oversized = vec![b' '; MAX_ENRICHMENT_BYTES + 1];
        assert!(parse_enrichment_bundle(&oversized).is_err());
    }

    #[test]
    fn rejects_invalid_epss_bounds_and_nan() {
        for bad in ["-0.01", "1.0001", ".nan", ".inf", "-.inf"] {
            let yaml = format!(
                "schema_version: 1\nsource: local\ngenerated_at_utc: '2026-12-13T00:00:00Z'\nentries:\n  - cve_id: CVE-2026-0001\n    kev: false\n    epss: {bad}\n"
            );
            assert!(
                parse_enrichment_bundle(yaml.as_bytes()).is_err(),
                "expected error for epss={bad}"
            );
        }
    }

    #[test]
    fn rejects_empty_cve_id() {
        let json = br#"{
            "schema_version": 1,
            "source": "local",
            "generated_at_utc": "2026-12-13T00:00:00Z",
            "entries": [{"cve_id": "   ", "kev": true}]
        }"#;
        assert!(parse_enrichment_bundle(json).is_err());
    }

    #[test]
    fn merges_duplicate_cve_conservatively() {
        let json = br#"{
            "schema_version": 1,
            "source": "local",
            "generated_at_utc": "2026-12-13T00:00:00Z",
            "entries": [
                {"cve_id": "CVE-2026-0001", "kev": true, "epss": 0.90},
                {"cve_id": "CVE-2026-0001", "kev": false, "epss": 0.15}
            ]
        }"#;
        let map = parse_enrichment_bundle(json).expect("valid");
        let rec = &map["CVE-2026-0001"];
        assert!(rec.kev);
        assert_eq!(rec.epss, Some(0.90));
    }

    #[test]
    fn parses_record_cap_and_near_byte_cap_with_finite_budgets() {
        let mut yaml = String::from(
            "schema_version: 1\nsource: local\ngenerated_at_utc: '2026-12-13T00:00:00Z'\nentries:\n",
        );
        for i in 0..MAX_ENRICHMENT_RECORDS {
            yaml.push_str(&format!(
                "  - cve_id: CVE-2026-{i:05}\n    kev: false\n    epss: 0.1\n"
            ));
        }
        let parsed = match parse_enrichment_bundle(yaml.as_bytes()) {
            Ok(parsed) => parsed,
            Err(error) => panic!("100k records fit: {error:?}"),
        };
        assert_eq!(parsed.len(), MAX_ENRICHMENT_RECORDS);
        yaml.push_str("  - cve_id: CVE-2026-over\n    kev: false\n    epss: 0.1\n");
        assert!(parse_enrichment_bundle(yaml.as_bytes()).is_err());

        let padding = "x".repeat(MAX_ENRICHMENT_BYTES - 128);
        let near_cap = format!(
            "schema_version: 1\nsource: {padding}\ngenerated_at_utc: '2026-12-13T00:00:00Z'\nentries: []\n"
        );
        assert!(near_cap.len() <= MAX_ENRICHMENT_BYTES);
        assert!(parse_enrichment_bundle(near_cap.as_bytes()).is_ok());
    }
}
