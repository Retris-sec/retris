//! Integration tests for canonical shared `PostureScorecardV1` fixtures
//! (`FX-01..FX-26`, `TASK-030` AC12, `D-029-09`).

use std::collections::BTreeSet;
use std::fs;
use std::path::Path;

use retris_core::scorecard::{
    classify_priority, parse_strict_utc_seconds, serialize_canonical, validate_canonical_scorecard,
    AdvisoryFreshness, AdvisoryProvenance, CorrelationState, EvidenceCompleteness, ExposureState,
    FindingConfidence, FindingMatchConfidence, FindingSeverity, KevState, PriorityBand,
    PriorityInput, RulesetVersion, ScorecardMode, ValidationOptions,
};
use retris_core::vuln::sha256_hex;

const FIXTURE_DIR: &str = "tests/fixtures/posture-scorecard-v1";

#[test]
fn scorecard_fixtures_manifest_and_all_26_scenarios() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join(FIXTURE_DIR);
    let manifest_text = fs::read_to_string(dir.join("manifest.sha256")).expect("manifest.sha256");

    let mut listed = BTreeSet::new();
    for line in manifest_text.lines() {
        let line = line.trim();
        if line.is_empty() {
            continue;
        }
        let (digest, name) = line
            .split_once("  ")
            .expect("manifest line format '<sha256>  <filename>'");
        let bytes = fs::read(dir.join(name)).expect("fixture file exists");
        let actual = sha256_hex(&bytes);
        assert_eq!(actual, digest, "sha256 mismatch for {name}");
        assert!(
            listed.insert(name.to_owned()),
            "duplicate manifest entry {name}"
        );
    }

    // No extra or missing files in fixture directory.
    let mut on_disk = BTreeSet::new();
    for entry in fs::read_dir(&dir).expect("read fixture dir") {
        let name = entry
            .expect("dir entry")
            .file_name()
            .to_string_lossy()
            .into_owned();
        if name != "manifest.sha256" {
            on_disk.insert(name);
        }
    }
    assert_eq!(
        listed, on_disk,
        "manifest must match fixture directory exactly"
    );
    assert_eq!(
        listed.len(),
        52,
        "expected FX-01..FX-26 input + expected JSON files"
    );

    for num in 1..=26u32 {
        let stem = format!("fx-{num:02}");
        let input_bytes = fs::read(dir.join(format!("{stem}.json"))).expect("input json");
        let expected_text =
            fs::read_to_string(dir.join(format!("{stem}.expected.json"))).expect("expected json");
        let expected: serde_json::Value =
            serde_json::from_str(&expected_text).expect("parse expected json");

        let mode = match expected["mode"].as_str().unwrap_or("audit") {
            "diagnostic" => ScorecardMode::Diagnostic,
            _ => ScorecardMode::Audit,
        };
        let support_v2 = expected["support_v2"].as_bool().unwrap_or(true);
        let allow_stale = expected["allow_stale"].as_bool().unwrap_or(false);
        let check_evidence_age = expected["check_evidence_age"].as_bool().unwrap_or(true);
        let now_utc_secs = expected["now_utc"]
            .as_str()
            .and_then(parse_strict_utc_seconds);
        let trusted_manifest_sha256 = expected["trusted_manifest_sha256"]
            .as_str()
            .map(ToOwned::to_owned);

        let opts = ValidationOptions {
            mode,
            support_v2,
            now_utc_secs,
            allow_stale,
            check_evidence_age,
            trusted_manifest_sha256,
        };

        let verdict = expected["verdict"].as_str().expect("verdict");
        match verdict {
            "accept" => {
                let res = validate_canonical_scorecard(&input_bytes, &opts)
                    .unwrap_or_else(|e| panic!("{stem} expected accept, got reject({})", e.code));

                // Round-trip canonical byte identity
                let reencoded = serialize_canonical(&res.scorecard).expect("reserialize");
                assert_eq!(
                    reencoded.as_bytes(),
                    input_bytes.as_slice(),
                    "{stem} canonical round-trip mismatch"
                );

                if let Some(exp_comp) = expected["evidence_completeness"].as_str() {
                    assert_eq!(
                        res.evidence_completeness.as_str(),
                        exp_comp,
                        "{stem} evidence_completeness"
                    );
                }
                if let Some(exp_prov) = expected["advisory_provenance"].as_str() {
                    assert_eq!(
                        res.advisory_provenance.as_str(),
                        exp_prov,
                        "{stem} advisory_provenance"
                    );
                }
                if let Some(exp_val) = expected["validity"].as_str() {
                    assert_eq!(
                        res.scorecard.advisory.freshness.to_validity().as_str(),
                        exp_val,
                        "{stem} validity"
                    );
                }
                if let Some(exp_band) = expected["first_finding_band"].as_str() {
                    assert_eq!(
                        res.scorecard.findings[0].priority.band.as_str(),
                        exp_band,
                        "{stem} band"
                    );
                }
                if let Some(exp_reasons) = expected["first_finding_reasons"].as_array() {
                    let got: Vec<&str> = res.scorecard.findings[0]
                        .priority
                        .reasons
                        .iter()
                        .map(|r| r.as_str())
                        .collect();
                    let want: Vec<&str> = exp_reasons
                        .iter()
                        .map(|v| v.as_str().expect("reason str"))
                        .collect();
                    assert_eq!(got, want, "{stem} reasons");
                }

                // Check badge-input predicate (D-029-01, D-029-07, D-029-11, D-029-12)
                if let Some(exp_badge) = expected["badge_inputs_eligible"].as_bool() {
                    let channel = expected["channel"].as_str().unwrap_or("enrolled_host");
                    let got_badge = channel == "enrolled_host"
                        && res.evidence_completeness == EvidenceCompleteness::Complete
                        && res.advisory_provenance == AdvisoryProvenance::Verified
                        && res.scorecard.advisory.freshness == AdvisoryFreshness::Fresh
                        && !res.scorecard.completeness.findings_truncated
                        && !res.scorecard.summary.has_p0
                        && !res.scorecard.findings.iter().any(|f| {
                            f.exposure.state == ExposureState::Private
                                || f.exposure.state == ExposureState::Unknown
                        });
                    assert_eq!(got_badge, exp_badge, "{stem} badge_inputs_eligible");
                }
            }
            "reject" => {
                let want_code = expected["error_code"].as_str().expect("error_code");
                let err = validate_canonical_scorecard(&input_bytes, &opts)
                    .expect_err(&format!("{stem} expected reject({want_code})"));
                assert_eq!(err.code, want_code, "{stem} error_code mismatch");
            }
            other => panic!("{stem} unknown verdict {other}"),
        }
    }
}

#[test]
fn scorecard_fixtures_enumerate_v1_720_and_v2_900() {
    let mut v1_total = 0usize;
    let mut v2_total = 0usize;
    let mut v2_private_p1 = 0usize;
    let mut v2_private_p2 = 0usize;

    for &sev in &FindingSeverity::ALL {
        for &kev in &KevState::ALL {
            for &exp in &ExposureState::V2_ALL {
                for &corr in &CorrelationState::ALL {
                    for &fresh in &AdvisoryFreshness::ALL {
                        let input = PriorityInput {
                            severity: sev,
                            kev,
                            exposure: exp,
                            correlation: corr,
                            freshness: fresh,
                            confidence: FindingConfidence::ExactDistroEvr,
                            match_confidence: FindingMatchConfidence::ExactExecutableRpm,
                        };
                        let r2 = classify_priority(RulesetVersion::V2, &input).expect("v2");
                        v2_total += 1;
                        if exp == ExposureState::Private && fresh == AdvisoryFreshness::Fresh {
                            match r2.band {
                                PriorityBand::P1 => v2_private_p1 += 1,
                                PriorityBand::P2 => v2_private_p2 += 1,
                                _ => panic!("private must never be P0 or P3"),
                            }
                        }
                        if exp != ExposureState::Private {
                            let r1 = classify_priority(RulesetVersion::V1, &input).expect("v1");
                            assert_eq!(r1, r2);
                            v1_total += 1;
                        } else {
                            assert_eq!(
                                classify_priority(RulesetVersion::V1, &input),
                                Err("constraint_violation")
                            );
                        }
                    }
                }
            }
        }
    }

    assert_eq!(v1_total, 720);
    assert_eq!(v2_total, 900);
    assert_eq!(v2_private_p1, 26);
    assert_eq!(v2_private_p2, 34);
}
