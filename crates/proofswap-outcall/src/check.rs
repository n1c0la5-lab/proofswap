//! From the agreed observation to a verified payment (SPEC §6.2, §6.3).

use crate::agree::AgreementError;
use crate::transform::Observation;
use proofswap_xmr_verify::{
    compute_txid, verify_payment, PaymentClaim, ProofErrorKind, VerifiedPayment, VerifyError,
};

/// A payment that passed agreement, txid recomputation and R1, R2, R3, R6.
/// R4 and R5 need order state (milestone M3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckedPayment {
    /// Block height the agreeing nodes report.
    pub height: u64,
    /// What the verifier found.
    pub payment: VerifiedPayment,
}

/// Why a payment check failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CheckError {
    /// The nodes did not agree, or too few answered.
    Agreement(AgreementError),
    /// t nodes agree the txid is unknown.
    TxNotFound,
    /// t nodes agree the tx is in the pool, not mined. Retry later.
    TxNotMined,
    /// t nodes agree the tx is mined but give no full blob (coinbase tx, or pruned
    /// nodes). Rejected as unsupported.
    NoFullBlob { height: u64 },
    /// The agreed blob does not hash to the claimed txid.
    TxidMismatch,
    /// The verifier rejected the payment.
    Verify(VerifyError),
}

/// SPEC §8 `ProofError`, plus `TxNotMined` and `RpcUnavailable` (SPEC v0.6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProofError {
    TxNotFound,
    TxNotMined,
    TxidMismatch,
    InvalidProof,
    WrongMessage,
    InsufficientAmount { got: u64, need: u64 },
    UnlockTimeSet,
    TooOld,
    TxidReused,
    UnsupportedTx,
    RpcDisagreement,
    RpcUnavailable,
}

impl CheckError {
    /// Maps onto SPEC §8 `ProofError`.
    pub fn proof_error(&self) -> ProofError {
        match self {
            CheckError::Agreement(AgreementError::NotEnoughResponses { .. }) => {
                ProofError::RpcUnavailable
            }
            CheckError::Agreement(AgreementError::NoAgreement { .. }) => {
                ProofError::RpcDisagreement
            }
            CheckError::TxNotFound => ProofError::TxNotFound,
            CheckError::TxNotMined => ProofError::TxNotMined,
            CheckError::NoFullBlob { .. } => ProofError::UnsupportedTx,
            CheckError::TxidMismatch => ProofError::TxidMismatch,
            CheckError::Verify(e) => match e.proof_error() {
                ProofErrorKind::TxidMismatch => ProofError::TxidMismatch,
                ProofErrorKind::InvalidProof => ProofError::InvalidProof,
                ProofErrorKind::WrongMessage => ProofError::WrongMessage,
                ProofErrorKind::InsufficientAmount { got, need } => {
                    ProofError::InsufficientAmount { got, need }
                }
                ProofErrorKind::UnlockTimeSet => ProofError::UnlockTimeSet,
                ProofErrorKind::TooOld => ProofError::TooOld,
                ProofErrorKind::TxidReused => ProofError::TxidReused,
                ProofErrorKind::UnsupportedTx => ProofError::UnsupportedTx,
            },
        }
    }

    /// Whether asking again later can change the answer.
    pub fn is_retryable(&self) -> bool {
        matches!(
            self,
            CheckError::Agreement(_) | CheckError::TxNotMined | CheckError::TxNotFound
        )
    }
}

/// The payment claim without the blob, which comes from the nodes.
#[derive(Debug, Clone, Copy)]
pub struct Claim<'a> {
    pub txid: [u8; 32],
    pub payee_address: &'a str,
    pub message: &'a str,
    pub proof: &'a str,
    pub min_amount: u64,
}

/// Agreement result ⇒ verified payment.
///
/// Order: only a mined tx with a full blob goes on; the txid is recomputed from
/// the blob and compared with the claim before anything else; then
/// `verify_payment` (address, proof, R6, R3, R1, R2).
pub fn check_payment(
    agreed: Result<Observation, AgreementError>,
    claim: &Claim<'_>,
) -> Result<CheckedPayment, CheckError> {
    let (height, blob) = match agreed.map_err(CheckError::Agreement)? {
        Observation::Mined { height, blob } => (height, blob),
        Observation::InPool => return Err(CheckError::TxNotMined),
        Observation::NotFound => return Err(CheckError::TxNotFound),
        Observation::NoFullBlob { height } => return Err(CheckError::NoFullBlob { height }),
        // agree() never returns a node error; treat one like no answer at all.
        Observation::NodeError(_) => {
            return Err(CheckError::Agreement(AgreementError::NotEnoughResponses {
                responses: 0,
                needed: 1,
            }))
        }
    };
    let computed = compute_txid(&blob).map_err(CheckError::Verify)?;
    if computed != claim.txid {
        return Err(CheckError::TxidMismatch);
    }
    let payment = verify_payment(&PaymentClaim {
        txid: claim.txid,
        tx_blob: &blob,
        payee_address: claim.payee_address,
        message: claim.message,
        proof: claim.proof,
        min_amount: claim.min_amount,
    })
    .map_err(CheckError::Verify)?;
    Ok(CheckedPayment { height, payment })
}
