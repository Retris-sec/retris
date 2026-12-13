//! Distro-aware RPM EVR (Epoch:Version-Release) comparison (TASK-017).
//!
//! Implements the RPM `rpmvercmp` segment algorithm in pure Rust with
//! support for `~` pre-release and `^` post-release markers.

use std::cmp::Ordering;

/// Parsed RPM Epoch, Version, Release tuple.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Evr {
    pub epoch: u32,
    pub version: String,
    pub release: String,
}

impl Evr {
    /// Formats as `E:V-R` for provenance and asset reporting.
    pub fn format_evr(&self) -> String {
        format!("{}:{}-{}", self.epoch, self.version, self.release)
    }
}

/// Compares two RPM EVR tuples (`epoch` -> `version` -> `release`).
pub fn compare_evr(a: &Evr, b: &Evr) -> Ordering {
    match a.epoch.cmp(&b.epoch) {
        Ordering::Equal => {}
        ord => return ord,
    }
    match rpmvercmp(&a.version, &b.version) {
        Ordering::Equal => {}
        ord => return ord,
    }
    rpmvercmp(&a.release, &b.release)
}

/// Pure-Rust implementation of RPM `rpmvercmp`.
pub fn rpmvercmp(a: &str, b: &str) -> Ordering {
    if a == b {
        return Ordering::Equal;
    }

    let ab = a.as_bytes();
    let bb = b.as_bytes();
    let mut i = 0usize;
    let mut j = 0usize;

    while i < ab.len() || j < bb.len() {
        while i < ab.len() && !ab[i].is_ascii_alphanumeric() && ab[i] != b'~' && ab[i] != b'^' {
            i += 1;
        }
        while j < bb.len() && !bb[j].is_ascii_alphanumeric() && bb[j] != b'~' && bb[j] != b'^' {
            j += 1;
        }

        // `~` sorts before everything, including end-of-string.
        let a_tilde = i < ab.len() && ab[i] == b'~';
        let b_tilde = j < bb.len() && bb[j] == b'~';
        if a_tilde || b_tilde {
            if !a_tilde {
                return Ordering::Greater;
            }
            if !b_tilde {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }

        // `^` sorts after end-of-string, but before normal segments.
        let a_caret = i < ab.len() && ab[i] == b'^';
        let b_caret = j < bb.len() && bb[j] == b'^';
        if a_caret || b_caret {
            if i == ab.len() {
                return Ordering::Less;
            }
            if j == bb.len() {
                return Ordering::Greater;
            }
            if !a_caret {
                return Ordering::Greater;
            }
            if !b_caret {
                return Ordering::Less;
            }
            i += 1;
            j += 1;
            continue;
        }

        if i == ab.len() || j == bb.len() {
            break;
        }

        let a_is_digit = ab[i].is_ascii_digit();
        let b_is_digit = bb[j].is_ascii_digit();

        let seg_a_start = i;
        while i < ab.len() && ab[i].is_ascii_digit() == a_is_digit && ab[i].is_ascii_alphanumeric()
        {
            i += 1;
        }

        let seg_b_start = j;
        while j < bb.len() && bb[j].is_ascii_digit() == b_is_digit && bb[j].is_ascii_alphanumeric()
        {
            j += 1;
        }

        let seg_a = &ab[seg_a_start..i];
        let seg_b = &bb[seg_b_start..j];

        if a_is_digit != b_is_digit {
            // Numeric segments always sort newer than alpha segments.
            return if a_is_digit {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }

        if a_is_digit {
            let trimmed_a = trim_leading_zeros(seg_a);
            let trimmed_b = trim_leading_zeros(seg_b);
            match trimmed_a.len().cmp(&trimmed_b.len()) {
                Ordering::Equal => match trimmed_a.cmp(trimmed_b) {
                    Ordering::Equal => {}
                    ord => return ord,
                },
                ord => return ord,
            }
        } else {
            match seg_a.cmp(seg_b) {
                Ordering::Equal => {}
                ord => return ord,
            }
        }
    }

    if i == ab.len() && j == bb.len() {
        Ordering::Equal
    } else if i == ab.len() {
        Ordering::Less
    } else {
        Ordering::Greater
    }
}

fn trim_leading_zeros(bytes: &[u8]) -> &[u8] {
    let first_nonzero = bytes.iter().position(|&b| b != b'0');
    match first_nonzero {
        Some(idx) => &bytes[idx..],
        None => b"",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rpmvercmp_basic_and_numeric() {
        assert_eq!(rpmvercmp("1.0", "1.0"), Ordering::Equal);
        assert_eq!(rpmvercmp("1.0", "2.0"), Ordering::Less);
        assert_eq!(rpmvercmp("2.0", "1.0"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.10", "1.2"), Ordering::Greater);
        assert_eq!(rpmvercmp("001.02", "1.2"), Ordering::Equal);
        assert_eq!(rpmvercmp("1.0a", "1.0"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0", "1.0a"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0a", "1.01"), Ordering::Less);
    }

    #[test]
    fn rpmvercmp_tilde_and_caret() {
        assert_eq!(rpmvercmp("1.0~rc1", "1.0"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0~rc1", "1.0~rc2"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0", "1.0~rc1"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0^git1", "1.0"), Ordering::Greater);
        assert_eq!(rpmvercmp("1.0^git1", "1.0.1"), Ordering::Less);
        assert_eq!(rpmvercmp("1.0~rc1^git1", "1.0~rc1"), Ordering::Greater);
    }

    #[test]
    fn compare_evr_respects_epoch_and_backport_release() {
        let old_epoch = Evr {
            epoch: 0,
            version: "9.9.9".to_string(),
            release: "10.fc44".to_string(),
        };
        let new_epoch = Evr {
            epoch: 1,
            version: "1.0.0".to_string(),
            release: "1.fc44".to_string(),
        };
        assert_eq!(compare_evr(&old_epoch, &new_epoch), Ordering::Less);

        let installed = Evr {
            epoch: 0,
            version: "3.2.2".to_string(),
            release: "1.fc44".to_string(),
        };
        let patched_backport = Evr {
            epoch: 0,
            version: "3.2.2".to_string(),
            release: "2.fc44".to_string(),
        };
        assert_eq!(compare_evr(&installed, &patched_backport), Ordering::Less);
        assert_eq!(
            compare_evr(&patched_backport, &patched_backport),
            Ordering::Equal
        );
    }
}
