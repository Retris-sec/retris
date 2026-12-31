//! Bounded, non-expanding YAML entry points used by all product YAML paths.

use serde::de::DeserializeOwned;
use std::fs::File;
use std::io::{self, Read};
use std::path::Path;

/// Maximum raw config/rules input. Existing supported files are far below this
/// bound; keeping it aligned with the established offline bundle cap prevents
/// an unbounded pre-parser allocation without changing normal configurations.
pub const MAX_CONFIG_YAML_BYTES: usize = 16 * 1024 * 1024;

/// Reads at most `max_bytes + 1`, rejecting overflow before handing bytes to a parser.
pub fn read_bounded_file(path: &Path, max_bytes: usize) -> io::Result<Vec<u8>> {
    let file = File::open(path)?;
    let mut bytes = Vec::with_capacity(max_bytes.saturating_add(1).min(8192));
    file.take(max_bytes.saturating_add(1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "YAML input exceeds size limit",
        ));
    }
    Ok(bytes)
}

fn options() -> serde_saphyr::Options {
    serde_saphyr::options! {
        strict_booleans: true,
        budget: serde_saphyr::budget! {
            max_reader_input_bytes: Some(MAX_CONFIG_YAML_BYTES),
            max_events: 2_000_000,
            // Sized from the legal 50k-advisory representative (including
            // name/source_rpm_name/arch and fixed EVR fields). Raw bytes,
            // events, depth, anchors, and aliases remain independently capped.
            max_nodes: 2_000_000,
            max_depth: 64,
            max_documents: 1,
            max_aliases: 50_000,
            max_anchors: 50_000,
            max_total_scalar_bytes: MAX_CONFIG_YAML_BYTES,
            max_recorded_anchor_events: 500_000,
            max_recorded_anchor_bytes: MAX_CONFIG_YAML_BYTES,
        },
        duplicate_keys: serde_saphyr::DuplicateKeyPolicy::Error,
        merge_keys: serde_saphyr::MergeKeyPolicy::Error,
        reject_unsupported_tags: true,
        non_finite_float_policy: serde_saphyr::NonFiniteFloatPolicy::RejectAlways,
        with_snippet: false,
    }
}

/// Deserialize one bounded YAML document without exposing parser snippets.
pub fn from_yaml_slice<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, serde_saphyr::Error> {
    if bytes.len() > MAX_CONFIG_YAML_BYTES {
        return Err(serde_saphyr::Error::from_source(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "YAML input exceeds size limit",
        )));
    }
    serde_saphyr::from_slice_with_options(bytes, options())
}

/// Serialize cache metadata using the replacement YAML implementation.
pub fn to_yaml_string<T: serde::Serialize>(
    value: &T,
) -> Result<String, serde_saphyr::SerializeError> {
    serde_saphyr::to_string(value)
}

#[cfg(test)]
mod tests {
    use super::from_yaml_slice;
    use serde::Deserialize;
    use std::fs;

    #[derive(Debug, Deserialize, PartialEq)]
    struct Small {
        value: String,
    }

    #[test]
    fn accepts_supported_scalar_and_rejects_parser_hazards() {
        let parsed: Small = from_yaml_slice(b"value: hello\n").unwrap();
        assert_eq!(
            parsed,
            Small {
                value: "hello".into()
            }
        );
        for (index, input) in [
            b"value: one\nvalue: two\n" as &[u8],
            b"---\nvalue: one\n---\nvalue: two\n",
            b"value: !custom hello\n",
            b"defaults: &defaults\n  value: hello\nvalue: x\n<<: *defaults\n",
        ]
        .into_iter()
        .enumerate()
        {
            assert!(
                from_yaml_slice::<Small>(input).is_err(),
                "hazard {index} accepted"
            );
        }
        assert!(from_yaml_slice::<Small>(&[0xff, 0xfe]).is_err());
    }

    #[test]
    fn preserves_strict_boolean_lexemes_for_daemon_opt_ins() {
        for value in ["true", "True", "TRUE", "false", "False", "FALSE"] {
            let yaml =
                format!("rules_path: /etc/retris/rules.yaml\nfirewall_control_enabled: {value}\n");
            let config: crate::DaemonConfig = from_yaml_slice(yaml.as_bytes()).unwrap();
            assert_eq!(
                config.firewall_control_enabled,
                value.eq_ignore_ascii_case("true")
            );
        }
        for value in ["yes", "no", "on", "off"] {
            let yaml =
                format!("rules_path: /etc/retris/rules.yaml\nfirewall_control_enabled: {value}\n");
            assert!(
                from_yaml_slice::<crate::DaemonConfig>(yaml.as_bytes()).is_err(),
                "accepted {value}"
            );
        }
    }

    #[test]
    fn rejects_excessive_nesting_without_parser_snippets() {
        let mut input = Vec::from(&b"value: "[..]);
        for _ in 0..80 {
            input.extend_from_slice(b"[");
        }
        input.extend(std::iter::repeat_n(b']', 80));
        let error = from_yaml_slice::<Small>(&input).unwrap_err().to_string();
        assert!(!error.contains("value:"));
    }

    #[test]
    fn bounded_file_reader_rejects_overflow_without_metadata_reliance() {
        let path = std::env::temp_dir().join(format!("retris-yaml-{}", std::process::id()));
        fs::write(&path, b"12345").unwrap();
        assert_eq!(super::read_bounded_file(&path, 5).unwrap(), b"12345");
        assert!(super::read_bounded_file(&path, 4).is_err());
        let _ = fs::remove_file(path);
    }
}
