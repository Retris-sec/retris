//! Deterministic priority classifier for `PostureScorecardV1` (`TASK-030`).
//!
//! Implements both:
//! - Frozen `priority-ruleset-v1` (ADR-009, 720 combinations; forbids
//!   `exposure.state = "private"`).
//! - `priority-ruleset-v2` (owner-approved `D-029-01`, 900 combinations;
//!   assigns a P2 floor to `private`-only findings while preserving
//!   independent P1 rules).
//!
//! No `unwrap()` / `expect()` in production paths.

/// Closed ruleset version enum (spec §4, `D-029-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RulesetVersion {
    V1,
    V2,
}

impl RulesetVersion {
    pub const fn as_str(self) -> &'static str {
        match self {
            RulesetVersion::V1 => "priority-ruleset-v1",
            RulesetVersion::V2 => "priority-ruleset-v2",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "priority-ruleset-v1" => Some(RulesetVersion::V1),
            "priority-ruleset-v2" => Some(RulesetVersion::V2),
            _ => None,
        }
    }
}

/// Canonical lowercase severity enum (spec §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingSeverity {
    Critical,
    High,
    Medium,
    Low,
    Unknown,
}

impl FindingSeverity {
    pub const fn as_str(self) -> &'static str {
        match self {
            FindingSeverity::Critical => "critical",
            FindingSeverity::High => "high",
            FindingSeverity::Medium => "medium",
            FindingSeverity::Low => "low",
            FindingSeverity::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "critical" => Some(FindingSeverity::Critical),
            "high" => Some(FindingSeverity::High),
            "medium" => Some(FindingSeverity::Medium),
            "low" => Some(FindingSeverity::Low),
            "unknown" => Some(FindingSeverity::Unknown),
            _ => None,
        }
    }

    pub const ALL: [FindingSeverity; 5] = [
        FindingSeverity::Critical,
        FindingSeverity::High,
        FindingSeverity::Medium,
        FindingSeverity::Low,
        FindingSeverity::Unknown,
    ];
}

/// Tri-state KEV enum (spec §5.7, `D-029-03`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum KevState {
    True,
    False,
    Unknown,
}

impl KevState {
    pub const fn as_str(self) -> &'static str {
        match self {
            KevState::True => "true",
            KevState::False => "false",
            KevState::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "true" => Some(KevState::True),
            "false" => Some(KevState::False),
            "unknown" => Some(KevState::Unknown),
            _ => None,
        }
    }

    pub const ALL: [KevState; 3] = [KevState::True, KevState::False, KevState::Unknown];
}

/// Finding exposure state (spec §5.7.1, `D-029-01`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExposureState {
    AnyPublic,
    Private,
    Loopback,
    None,
    Unknown,
}

impl ExposureState {
    pub const fn as_str(self) -> &'static str {
        match self {
            ExposureState::AnyPublic => "any_public",
            ExposureState::Private => "private",
            ExposureState::Loopback => "loopback",
            ExposureState::None => "none",
            ExposureState::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "any_public" => Some(ExposureState::AnyPublic),
            "private" => Some(ExposureState::Private),
            "loopback" => Some(ExposureState::Loopback),
            "none" => Some(ExposureState::None),
            "unknown" => Some(ExposureState::Unknown),
            _ => None,
        }
    }

    pub const V1_ALL: [ExposureState; 4] = [
        ExposureState::AnyPublic,
        ExposureState::Loopback,
        ExposureState::None,
        ExposureState::Unknown,
    ];

    pub const V2_ALL: [ExposureState; 5] = [
        ExposureState::AnyPublic,
        ExposureState::Private,
        ExposureState::Loopback,
        ExposureState::None,
        ExposureState::Unknown,
    ];
}

/// Correlation state (spec §8).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CorrelationState {
    Disabled,
    Partial,
    Complete,
    Unknown,
}

impl CorrelationState {
    pub const fn as_str(self) -> &'static str {
        match self {
            CorrelationState::Disabled => "disabled",
            CorrelationState::Partial => "partial",
            CorrelationState::Complete => "complete",
            CorrelationState::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "disabled" => Some(CorrelationState::Disabled),
            "partial" => Some(CorrelationState::Partial),
            "complete" => Some(CorrelationState::Complete),
            "unknown" => Some(CorrelationState::Unknown),
            _ => None,
        }
    }

    pub const ALL: [CorrelationState; 4] = [
        CorrelationState::Disabled,
        CorrelationState::Partial,
        CorrelationState::Complete,
        CorrelationState::Unknown,
    ];
}

/// Advisory freshness state (spec §5.4, §7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdvisoryFreshness {
    Fresh,
    StaleWarning,
    StaleOverride,
}

impl AdvisoryFreshness {
    pub const fn as_str(self) -> &'static str {
        match self {
            AdvisoryFreshness::Fresh => "fresh",
            AdvisoryFreshness::StaleWarning => "stale_warning",
            AdvisoryFreshness::StaleOverride => "stale_override",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "fresh" => Some(AdvisoryFreshness::Fresh),
            "stale_warning" => Some(AdvisoryFreshness::StaleWarning),
            "stale_override" => Some(AdvisoryFreshness::StaleOverride),
            _ => None,
        }
    }

    pub const fn to_validity(self) -> AssessmentValidity {
        match self {
            AdvisoryFreshness::Fresh => AssessmentValidity::Valid,
            AdvisoryFreshness::StaleWarning => AssessmentValidity::Provisional,
            AdvisoryFreshness::StaleOverride => AssessmentValidity::Invalid,
        }
    }

    pub const ALL: [AdvisoryFreshness; 3] = [
        AdvisoryFreshness::Fresh,
        AdvisoryFreshness::StaleWarning,
        AdvisoryFreshness::StaleOverride,
    ];
}

/// Package-matching confidence dimension (spec §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingConfidence {
    ExactDistroEvr,
    SourceRpmMatch,
    Unknown,
}

impl FindingConfidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            FindingConfidence::ExactDistroEvr => "exact_distro_evr",
            FindingConfidence::SourceRpmMatch => "source_rpm_match",
            FindingConfidence::Unknown => "unknown",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "exact_distro_evr" => Some(FindingConfidence::ExactDistroEvr),
            "source_rpm_match" => Some(FindingConfidence::SourceRpmMatch),
            "unknown" => Some(FindingConfidence::Unknown),
            _ => None,
        }
    }
}

/// Executable-to-package correlation confidence dimension (spec §5.7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FindingMatchConfidence {
    ExactExecutableRpm,
    Unknown,
    NotApplicable,
}

impl FindingMatchConfidence {
    pub const fn as_str(self) -> &'static str {
        match self {
            FindingMatchConfidence::ExactExecutableRpm => "exact_executable_rpm",
            FindingMatchConfidence::Unknown => "unknown",
            FindingMatchConfidence::NotApplicable => "not_applicable",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "exact_executable_rpm" => Some(FindingMatchConfidence::ExactExecutableRpm),
            "unknown" => Some(FindingMatchConfidence::Unknown),
            "not_applicable" => Some(FindingMatchConfidence::NotApplicable),
            _ => None,
        }
    }
}

/// Deterministic priority band (ADR-009, spec §5.7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PriorityBand {
    P0,
    P1,
    P2,
    P3,
}

impl PriorityBand {
    pub const fn as_str(self) -> &'static str {
        match self {
            PriorityBand::P0 => "P0",
            PriorityBand::P1 => "P1",
            PriorityBand::P2 => "P2",
            PriorityBand::P3 => "P3",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "P0" => Some(PriorityBand::P0),
            "P1" => Some(PriorityBand::P1),
            "P2" => Some(PriorityBand::P2),
            "P3" => Some(PriorityBand::P3),
            _ => None,
        }
    }
}

/// Assessment validity derived from advisory freshness (spec §5.7.2, §7.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum AssessmentValidity {
    Valid,
    Provisional,
    Invalid,
}

impl AssessmentValidity {
    pub const fn as_str(self) -> &'static str {
        match self {
            AssessmentValidity::Valid => "valid",
            AssessmentValidity::Provisional => "provisional",
            AssessmentValidity::Invalid => "invalid",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "valid" => Some(AssessmentValidity::Valid),
            "provisional" => Some(AssessmentValidity::Provisional),
            "invalid" => Some(AssessmentValidity::Invalid),
            _ => None,
        }
    }
}

/// Closed reason-code enum (spec §7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PriorityReason {
    KevTrueExposed,
    P0BlockedSourceRpmMatch,
    KevTrue,
    CriticalHighExposed,
    CriticalCorrelationIncomplete,
    CompleteEvidenceLowMedium,
    KevUnknownExposed,
    CorrelationIncomplete,
    UnknownExposure,
    PrivateExposureFloor,
    IncompleteOrUnknownEvidence,
    StaleWarningP0Downgraded,
    StaleOverrideInvalid,
}

impl PriorityReason {
    pub const fn as_str(self) -> &'static str {
        match self {
            PriorityReason::KevTrueExposed => "kev_true_exposed",
            PriorityReason::P0BlockedSourceRpmMatch => "p0_blocked_source_rpm_match",
            PriorityReason::KevTrue => "kev_true",
            PriorityReason::CriticalHighExposed => "critical_high_exposed",
            PriorityReason::CriticalCorrelationIncomplete => "critical_correlation_incomplete",
            PriorityReason::CompleteEvidenceLowMedium => "complete_evidence_low_medium",
            PriorityReason::KevUnknownExposed => "kev_unknown_exposed",
            PriorityReason::CorrelationIncomplete => "correlation_incomplete",
            PriorityReason::UnknownExposure => "unknown_exposure",
            PriorityReason::PrivateExposureFloor => "private_exposure_floor",
            PriorityReason::IncompleteOrUnknownEvidence => "incomplete_or_unknown_evidence",
            PriorityReason::StaleWarningP0Downgraded => "stale_warning_p0_downgraded",
            PriorityReason::StaleOverrideInvalid => "stale_override_invalid",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s {
            "kev_true_exposed" => Some(PriorityReason::KevTrueExposed),
            "p0_blocked_source_rpm_match" => Some(PriorityReason::P0BlockedSourceRpmMatch),
            "kev_true" => Some(PriorityReason::KevTrue),
            "critical_high_exposed" => Some(PriorityReason::CriticalHighExposed),
            "critical_correlation_incomplete" => {
                Some(PriorityReason::CriticalCorrelationIncomplete)
            }
            "complete_evidence_low_medium" => Some(PriorityReason::CompleteEvidenceLowMedium),
            "kev_unknown_exposed" => Some(PriorityReason::KevUnknownExposed),
            "correlation_incomplete" => Some(PriorityReason::CorrelationIncomplete),
            "unknown_exposure" => Some(PriorityReason::UnknownExposure),
            "private_exposure_floor" => Some(PriorityReason::PrivateExposureFloor),
            "incomplete_or_unknown_evidence" => Some(PriorityReason::IncompleteOrUnknownEvidence),
            "stale_warning_p0_downgraded" => Some(PriorityReason::StaleWarningP0Downgraded),
            "stale_override_invalid" => Some(PriorityReason::StaleOverrideInvalid),
            _ => None,
        }
    }

    pub const fn is_stale_reason(self) -> bool {
        matches!(
            self,
            PriorityReason::StaleWarningP0Downgraded | PriorityReason::StaleOverrideInvalid
        )
    }
}

/// Input dimensions for deterministic priority classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityInput {
    pub severity: FindingSeverity,
    pub kev: KevState,
    pub exposure: ExposureState,
    pub correlation: CorrelationState,
    pub freshness: AdvisoryFreshness,
    pub confidence: FindingConfidence,
    pub match_confidence: FindingMatchConfidence,
}

/// Classified priority output (band, validity, and 1..=2 canonical reasons).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriorityResult {
    pub band: PriorityBand,
    pub validity: AssessmentValidity,
    pub reasons: Vec<PriorityReason>,
}

/// Deterministic classifier for `priority-ruleset-v1` and `priority-ruleset-v2`.
///
/// Rejects `ExposureState::Private` under `priority-ruleset-v1` with an error
/// code string `"constraint_violation"`.
pub fn classify_priority(
    ruleset: RulesetVersion,
    input: &PriorityInput,
) -> std::result::Result<PriorityResult, &'static str> {
    if ruleset == RulesetVersion::V1 && input.exposure == ExposureState::Private {
        return Err("constraint_violation");
    }

    let p0_base = input.kev == KevState::True
        && input.exposure == ExposureState::AnyPublic
        && input.correlation == CorrelationState::Complete
        && matches!(
            input.severity,
            FindingSeverity::Critical | FindingSeverity::High
        )
        && input.match_confidence == FindingMatchConfidence::ExactExecutableRpm;

    let (fresh_band, primary) = if p0_base && input.confidence == FindingConfidence::ExactDistroEvr
    {
        (PriorityBand::P0, PriorityReason::KevTrueExposed)
    } else if p0_base && input.confidence == FindingConfidence::SourceRpmMatch {
        (PriorityBand::P1, PriorityReason::P0BlockedSourceRpmMatch)
    } else if input.kev == KevState::True {
        (PriorityBand::P1, PriorityReason::KevTrue)
    } else if matches!(
        input.severity,
        FindingSeverity::Critical | FindingSeverity::High
    ) && input.exposure == ExposureState::AnyPublic
    {
        (PriorityBand::P1, PriorityReason::CriticalHighExposed)
    } else if input.severity == FindingSeverity::Critical
        && input.correlation != CorrelationState::Complete
    {
        (
            PriorityBand::P1,
            PriorityReason::CriticalCorrelationIncomplete,
        )
    } else if matches!(
        input.severity,
        FindingSeverity::Low | FindingSeverity::Medium
    ) && input.kev == KevState::False
        && input.correlation == CorrelationState::Complete
        && (matches!(
            input.exposure,
            ExposureState::Loopback | ExposureState::None
        ) || (input.severity == FindingSeverity::Low
            && input.exposure == ExposureState::AnyPublic))
    {
        (PriorityBand::P3, PriorityReason::CompleteEvidenceLowMedium)
    } else if input.kev == KevState::Unknown && input.exposure == ExposureState::AnyPublic {
        (PriorityBand::P2, PriorityReason::KevUnknownExposed)
    } else if input.correlation != CorrelationState::Complete {
        (PriorityBand::P2, PriorityReason::CorrelationIncomplete)
    } else if input.exposure == ExposureState::Unknown {
        (PriorityBand::P2, PriorityReason::UnknownExposure)
    } else if ruleset == RulesetVersion::V2 && input.exposure == ExposureState::Private {
        (PriorityBand::P2, PriorityReason::PrivateExposureFloor)
    } else {
        (
            PriorityBand::P2,
            PriorityReason::IncompleteOrUnknownEvidence,
        )
    };

    let (band, validity, reasons) = match input.freshness {
        AdvisoryFreshness::Fresh => (fresh_band, AssessmentValidity::Valid, vec![primary]),
        AdvisoryFreshness::StaleWarning => {
            if fresh_band == PriorityBand::P0 {
                (
                    PriorityBand::P1,
                    AssessmentValidity::Provisional,
                    vec![primary, PriorityReason::StaleWarningP0Downgraded],
                )
            } else {
                (fresh_band, AssessmentValidity::Provisional, vec![primary])
            }
        }
        AdvisoryFreshness::StaleOverride => {
            let final_band = if fresh_band == PriorityBand::P0 {
                PriorityBand::P1
            } else {
                fresh_band
            };
            (
                final_band,
                AssessmentValidity::Invalid,
                vec![primary, PriorityReason::StaleOverrideInvalid],
            )
        }
    };

    Ok(PriorityResult {
        band,
        validity,
        reasons,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn ruleset_v1_exhaustive_720_and_rejects_private() {
        let mut counts: BTreeMap<(&str, &str, &str), usize> = BTreeMap::new();
        let mut total = 0usize;
        for &sev in &FindingSeverity::ALL {
            for &kev in &KevState::ALL {
                for &exp in &ExposureState::V1_ALL {
                    for &corr in &CorrelationState::ALL {
                        for &fresh in &AdvisoryFreshness::ALL {
                            let res = classify_priority(
                                RulesetVersion::V1,
                                &PriorityInput {
                                    severity: sev,
                                    kev,
                                    exposure: exp,
                                    correlation: corr,
                                    freshness: fresh,
                                    confidence: FindingConfidence::ExactDistroEvr,
                                    match_confidence: FindingMatchConfidence::ExactExecutableRpm,
                                },
                            )
                            .expect("v1 valid input");
                            assert!((1..=2).contains(&res.reasons.len()));
                            assert!(!res.reasons.contains(&PriorityReason::PrivateExposureFloor));
                            *counts
                                .entry((fresh.as_str(), res.band.as_str(), res.validity.as_str()))
                                .or_insert(0) += 1;
                            total += 1;
                        }
                    }
                }
            }
        }
        assert_eq!(total, 720);
        assert_eq!(counts.get(&("fresh", "P0", "valid")), Some(&2));
        assert_eq!(counts.get(&("fresh", "P1", "valid")), Some(&112));
        assert_eq!(counts.get(&("fresh", "P2", "valid")), Some(&121));
        assert_eq!(counts.get(&("fresh", "P3", "valid")), Some(&5));
        assert_eq!(
            counts.get(&("stale_warning", "P1", "provisional")),
            Some(&114)
        );
        assert_eq!(
            counts.get(&("stale_warning", "P2", "provisional")),
            Some(&121)
        );
        assert_eq!(
            counts.get(&("stale_warning", "P3", "provisional")),
            Some(&5)
        );
        assert_eq!(counts.get(&("stale_override", "P1", "invalid")), Some(&114));
        assert_eq!(counts.get(&("stale_override", "P2", "invalid")), Some(&121));
        assert_eq!(counts.get(&("stale_override", "P3", "invalid")), Some(&5));

        let rejected = classify_priority(
            RulesetVersion::V1,
            &PriorityInput {
                severity: FindingSeverity::Medium,
                kev: KevState::False,
                exposure: ExposureState::Private,
                correlation: CorrelationState::Complete,
                freshness: AdvisoryFreshness::Fresh,
                confidence: FindingConfidence::ExactDistroEvr,
                match_confidence: FindingMatchConfidence::ExactExecutableRpm,
            },
        );
        assert_eq!(rejected, Err("constraint_violation"));
    }

    #[test]
    fn ruleset_v2_exhaustive_900_and_private_semantics() {
        let mut fresh_bands: BTreeMap<&str, usize> = BTreeMap::new();
        let mut private_fresh_bands: BTreeMap<&str, usize> = BTreeMap::new();
        let mut private_fresh_reasons: BTreeMap<(&str, &str), usize> = BTreeMap::new();
        let mut total = 0usize;

        for &sev in &FindingSeverity::ALL {
            for &kev in &KevState::ALL {
                for &exp in &ExposureState::V2_ALL {
                    for &corr in &CorrelationState::ALL {
                        for &fresh in &AdvisoryFreshness::ALL {
                            let res = classify_priority(
                                RulesetVersion::V2,
                                &PriorityInput {
                                    severity: sev,
                                    kev,
                                    exposure: exp,
                                    correlation: corr,
                                    freshness: fresh,
                                    confidence: FindingConfidence::ExactDistroEvr,
                                    match_confidence: FindingMatchConfidence::ExactExecutableRpm,
                                },
                            )
                            .expect("v2 valid input");
                            assert!((1..=2).contains(&res.reasons.len()));
                            total += 1;
                            if fresh == AdvisoryFreshness::Fresh {
                                *fresh_bands.entry(res.band.as_str()).or_insert(0) += 1;
                                if exp == ExposureState::Private {
                                    assert_ne!(res.band, PriorityBand::P0);
                                    assert_ne!(res.band, PriorityBand::P3);
                                    *private_fresh_bands.entry(res.band.as_str()).or_insert(0) += 1;
                                    *private_fresh_reasons
                                        .entry((res.band.as_str(), res.reasons[0].as_str()))
                                        .or_insert(0) += 1;
                                }
                            }
                            if exp != ExposureState::Private {
                                let v1_res = classify_priority(
                                    RulesetVersion::V1,
                                    &PriorityInput {
                                        severity: sev,
                                        kev,
                                        exposure: exp,
                                        correlation: corr,
                                        freshness: fresh,
                                        confidence: FindingConfidence::ExactDistroEvr,
                                        match_confidence:
                                            FindingMatchConfidence::ExactExecutableRpm,
                                    },
                                )
                                .expect("v1 parity");
                                assert_eq!(res, v1_res);
                            }
                        }
                    }
                }
            }
        }
        assert_eq!(total, 900);
        assert_eq!(fresh_bands.get("P0"), Some(&2));
        assert_eq!(fresh_bands.get("P1"), Some(&138));
        assert_eq!(fresh_bands.get("P2"), Some(&155));
        assert_eq!(fresh_bands.get("P3"), Some(&5));

        assert_eq!(private_fresh_bands.get("P0"), None);
        assert_eq!(private_fresh_bands.get("P1"), Some(&26));
        assert_eq!(private_fresh_bands.get("P2"), Some(&34));
        assert_eq!(private_fresh_bands.get("P3"), None);
        assert_eq!(private_fresh_reasons.get(&("P1", "kev_true")), Some(&20));
        assert_eq!(
            private_fresh_reasons.get(&("P1", "critical_correlation_incomplete")),
            Some(&6)
        );
        assert_eq!(
            private_fresh_reasons.get(&("P2", "correlation_incomplete")),
            Some(&24)
        );
        assert_eq!(
            private_fresh_reasons.get(&("P2", "private_exposure_floor")),
            Some(&10)
        );
    }

    #[test]
    fn priority_confidence_gates_and_freshness_validity() {
        let base = PriorityInput {
            severity: FindingSeverity::Critical,
            kev: KevState::True,
            exposure: ExposureState::AnyPublic,
            correlation: CorrelationState::Complete,
            freshness: AdvisoryFreshness::Fresh,
            confidence: FindingConfidence::ExactDistroEvr,
            match_confidence: FindingMatchConfidence::ExactExecutableRpm,
        };

        let p0 = classify_priority(RulesetVersion::V1, &base).expect("p0");
        assert_eq!(p0.band, PriorityBand::P0);
        assert_eq!(p0.validity, AssessmentValidity::Valid);
        assert_eq!(p0.reasons, vec![PriorityReason::KevTrueExposed]);

        let blocked = classify_priority(
            RulesetVersion::V1,
            &PriorityInput {
                confidence: FindingConfidence::SourceRpmMatch,
                ..base
            },
        )
        .expect("blocked");
        assert_eq!(blocked.band, PriorityBand::P1);
        assert_eq!(
            blocked.reasons,
            vec![PriorityReason::P0BlockedSourceRpmMatch]
        );

        let unverified_exe = classify_priority(
            RulesetVersion::V1,
            &PriorityInput {
                match_confidence: FindingMatchConfidence::Unknown,
                ..base
            },
        )
        .expect("unverified_exe");
        assert_eq!(unverified_exe.band, PriorityBand::P1);
        assert_eq!(unverified_exe.reasons, vec![PriorityReason::KevTrue]);

        let stale_warn = classify_priority(
            RulesetVersion::V1,
            &PriorityInput {
                freshness: AdvisoryFreshness::StaleWarning,
                ..base
            },
        )
        .expect("stale_warn");
        assert_eq!(stale_warn.band, PriorityBand::P1);
        assert_eq!(stale_warn.validity, AssessmentValidity::Provisional);
        assert_eq!(
            stale_warn.reasons,
            vec![
                PriorityReason::KevTrueExposed,
                PriorityReason::StaleWarningP0Downgraded,
            ]
        );

        let stale_ovr = classify_priority(
            RulesetVersion::V1,
            &PriorityInput {
                freshness: AdvisoryFreshness::StaleOverride,
                ..base
            },
        )
        .expect("stale_ovr");
        assert_eq!(stale_ovr.band, PriorityBand::P1);
        assert_eq!(stale_ovr.validity, AssessmentValidity::Invalid);
        assert_eq!(
            stale_ovr.reasons,
            vec![
                PriorityReason::KevTrueExposed,
                PriorityReason::StaleOverrideInvalid,
            ]
        );
    }
}
