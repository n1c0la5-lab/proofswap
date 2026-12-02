//! t-of-k agreement over the transformed responses of k nodes (SPEC §6.2, §7).

use crate::transform::Observation;
use core::fmt;

/// Largest supported k.
pub const MAX_NODES: usize = 16;

/// A validated `(k, t)` pair: `1 ≤ t ≤ k ≤ MAX_NODES` and `2t > k`.
///
/// `2t > k` means two disjoint groups of nodes can never both reach t, so at most
/// one observation can win. Default k = 3, t = 2.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Threshold {
    k: usize,
    t: usize,
}

/// Why a `(k, t)` pair is rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ThresholdError {
    /// k is 0 or above [`MAX_NODES`].
    NodeCount(usize),
    /// t is 0 or above k.
    Range { k: usize, t: usize },
    /// `2t ≤ k`: two different answers could both reach t.
    NotMajority { k: usize, t: usize },
}

impl Threshold {
    pub fn new(k: usize, t: usize) -> Result<Self, ThresholdError> {
        if k == 0 || k > MAX_NODES {
            return Err(ThresholdError::NodeCount(k));
        }
        if t == 0 || t > k {
            return Err(ThresholdError::Range { k, t });
        }
        if 2 * t <= k {
            return Err(ThresholdError::NotMajority { k, t });
        }
        Ok(Threshold { k, t })
    }

    pub fn k(&self) -> usize {
        self.k
    }

    pub fn t(&self) -> usize {
        self.t
    }
}

impl fmt::Display for ThresholdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ThresholdError::NodeCount(k) => write!(f, "need 1..={MAX_NODES} nodes, got {k}"),
            ThresholdError::Range { k, t } => write!(f, "threshold {t} not in 1..={k}"),
            ThresholdError::NotMajority { k, t } => {
                write!(f, "threshold {t} of {k} is not a strict majority")
            }
        }
    }
}

/// Why no observation was agreed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AgreementError {
    /// Fewer than t nodes gave a statement about the tx at all (outcall failed,
    /// no replica consensus, node error).
    NotEnoughResponses { responses: usize, needed: usize },
    /// At least t nodes answered, but no single answer reached t.
    NoAgreement {
        responses: usize,
        best: usize,
        needed: usize,
    },
}

/// Agreement over one outcall result per node.
///
/// `results[i]` is the transformed body from node `i`, or `None` if the outcall
/// to that node failed. Bodies that do not decode, and [`Observation::NodeError`]s,
/// count as no answer. Agreement compares the canonical bytes: an observation
/// wins if at least t nodes returned exactly the same bytes.
///
/// # Panics
/// If `results.len() != threshold.k()` (a caller bug).
pub fn agree(
    results: &[Option<&[u8]>],
    threshold: Threshold,
) -> Result<Observation, AgreementError> {
    assert_eq!(results.len(), threshold.k(), "one result per node");
    let facts: Vec<&[u8]> = results
        .iter()
        .flatten()
        .copied()
        .filter(|b| Observation::decode(b).is_some_and(|o| o.is_fact()))
        .collect();
    let needed = threshold.t();
    if facts.len() < needed {
        return Err(AgreementError::NotEnoughResponses {
            responses: facts.len(),
            needed,
        });
    }
    let mut best: Option<(&[u8], usize)> = None;
    for (i, a) in facts.iter().enumerate() {
        let votes = facts[i..].iter().filter(|b| *b == a).count();
        if best.is_none_or(|(_, n)| votes > n) {
            best = Some((a, votes));
        }
    }
    let (bytes, votes) = best.expect("facts is not empty");
    if votes >= needed {
        Ok(Observation::decode(bytes).expect("filtered above"))
    } else {
        Err(AgreementError::NoAgreement {
            responses: facts.len(),
            best: votes,
            needed,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn threshold_rules() {
        assert!(Threshold::new(3, 2).is_ok());
        assert!(Threshold::new(1, 1).is_ok());
        assert!(Threshold::new(5, 3).is_ok());
        assert_eq!(
            Threshold::new(4, 2),
            Err(ThresholdError::NotMajority { k: 4, t: 2 })
        );
        assert_eq!(
            Threshold::new(3, 4),
            Err(ThresholdError::Range { k: 3, t: 4 })
        );
        assert_eq!(
            Threshold::new(3, 0),
            Err(ThresholdError::Range { k: 3, t: 0 })
        );
        assert_eq!(Threshold::new(0, 0), Err(ThresholdError::NodeCount(0)));
        assert_eq!(Threshold::new(17, 9), Err(ThresholdError::NodeCount(17)));
    }
}
