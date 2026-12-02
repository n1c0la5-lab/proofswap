//! # proofswap-outcall
//!
//! The Monero-node side of the ProofSwap canister (SPEC §6.2), as plain functions
//! without any Internet Computer dependency, so every step can be tested on real
//! recorded node responses without a replica:
//!
//! 1. [`request`]: the `POST /get_transactions` call sent to each of the k nodes.
//! 2. [`transform`]: reduces one node response to a canonical [`Observation`].
//!    This runs inside the canister's transform function on every replica, and
//!    replicas only reach consensus on an outcall if their transformed bytes are
//!    identical. Everything volatile is dropped here.
//! 3. [`agree`]: t-of-k agreement over the k transformed responses.
//! 4. [`check`]: turns the agreed observation into a verified payment: txid
//!    recomputed from the blob, then `proofswap-xmr-verify`.
//!
//! ## Trust
//! Agreement of t nodes is the trust assumption (SPEC §10): t colluding nodes can
//! report a transaction as mined that is not, or that is invalid. The txid check
//! only binds the blob to the txid, not to the chain.
//!
//! ## Rule for a moving answer (SPEC §6.2)
//! Only a **mined** transaction is accepted. A transaction in the pool is
//! reported as [`Observation::InPool`] with no blob and no height, and the check
//! answers "not mined yet, try again later". The only fields that survive the
//! transform are fixed once a transaction is mined (`as_hex`, `block_height`) or
//! fixed while it is in the pool (`in_pool`). A transaction that is mined while
//! the replicas query a node, or a reorg in that moment, makes the replicas'
//! transformed bytes differ for that one outcall: the outcall fails, the node
//! counts as not answering, and the check reports a retryable error. It can never
//! mix a pool answer with a mined one.

#![forbid(unsafe_code)]
#![deny(missing_debug_implementations)]

pub mod agree;
pub mod check;
pub mod request;
pub mod transform;

pub use agree::{agree, AgreementError, Threshold, ThresholdError};
pub use check::{check_payment, CheckError, CheckedPayment, Claim, ProofError};
pub use request::{request_body, request_url, GET_TRANSACTIONS_PATH};
pub use transform::{observe, transform, NodeError, Observation};

/// Lowercase hex encoding.
pub fn encode_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(HEX[(b >> 4) as usize] as char);
        s.push(HEX[(b & 0xf) as usize] as char);
    }
    s
}
