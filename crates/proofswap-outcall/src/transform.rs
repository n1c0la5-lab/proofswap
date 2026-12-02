//! The outcall transform: one node response ⇒ one canonical [`Observation`].
//!
//! On the Internet Computer every replica of the subnet sends the request itself
//! and runs the canister's transform on what it got back. Consensus needs at least
//! 2/3 of the replicas to produce **byte-identical** transformed responses;
//! otherwise the outcall fails. So the transform keeps only what is the same for
//! every replica asking the same node at about the same time, and encodes it in
//! one fixed byte layout.
//!
//! Kept: `as_hex` (decoded to bytes), `block_height`, `in_pool`, and whether the
//! node knows the tx at all. Dropped: HTTP headers, `credits`, `top_hash`,
//! `untrusted`, the `status` string (only checked for `"OK"`), `confirmations`
//! (grows with the chain tip), `block_timestamp`, `double_spend_seen`,
//! `output_indices`, `prunable_hash`, `pruned_as_hex`, `prunable_as_hex`,
//! `as_json`, `tx_hash` (only checked), and `txs_as_hex` (a deprecated copy of
//! `as_hex`). JSON key order and whitespace do not matter because the output is
//! built from parsed values, never from the response text.

use proofswap_xmr_verify::decode_hex;
use serde_json::Value;

/// What one node says about one txid, after the transform.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Observation {
    /// Mined at `height`, full blob available.
    Mined { height: u64, blob: Vec<u8> },
    /// In the node's pool, not mined. Height and blob are deliberately dropped.
    InPool,
    /// The node does not know the txid (`missed_tx`).
    NotFound,
    /// Mined at `height`, but the node returns only `pruned_as_hex` and no
    /// `as_hex`. That is the case for every coinbase tx (it has no prunable part)
    /// and, on a pruned node, for most txs older than its unpruned tail. Without
    /// the full blob the txid cannot be recomputed, so the check rejects it.
    NoFullBlob { height: u64 },
    /// The response says nothing about the tx. Counted as "no answer".
    NodeError(NodeError),
}

/// Why a response carries no usable statement about the tx.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NodeError {
    /// HTTP status other than 200.
    HttpStatus(u16),
    /// JSON `status` is not `"OK"` (e.g. `"BUSY"`).
    RpcStatus,
    /// Not JSON, or fields missing or of the wrong type, or bad hex.
    Malformed,
    /// The response is about a different txid, or more than one tx.
    WrongTx,
    /// The transform context is not a 32-byte txid (canister bug).
    BadContext,
}

const VERSION: u8 = 1;
const TAG_MINED: u8 = 1;
const TAG_IN_POOL: u8 = 2;
const TAG_NOT_FOUND: u8 = 3;
const TAG_NO_FULL_BLOB: u8 = 4;
const TAG_NODE_ERROR: u8 = 5;

const ERR_HTTP: u8 = 1;
const ERR_RPC: u8 = 2;
const ERR_MALFORMED: u8 = 3;
const ERR_WRONG_TX: u8 = 4;
const ERR_BAD_CONTEXT: u8 = 5;

impl Observation {
    /// Whether this is a statement about the tx (and so takes part in agreement).
    pub fn is_fact(&self) -> bool {
        !matches!(self, Observation::NodeError(_))
    }

    /// Canonical encoding: `[version, tag, payload...]`.
    ///
    /// - `Mined`: tag 1, height as u64 big-endian, then the blob bytes.
    /// - `InPool`: tag 2. `NotFound`: tag 3.
    /// - `NoFullBlob`: tag 4, height as u64 big-endian.
    /// - `NodeError`: tag 5, error code, u16 big-endian HTTP status (0 if none).
    pub fn encode(&self) -> Vec<u8> {
        let mut out = vec![VERSION];
        match self {
            Observation::Mined { height, blob } => {
                out.reserve(9 + blob.len());
                out.push(TAG_MINED);
                out.extend_from_slice(&height.to_be_bytes());
                out.extend_from_slice(blob);
            }
            Observation::InPool => out.push(TAG_IN_POOL),
            Observation::NotFound => out.push(TAG_NOT_FOUND),
            Observation::NoFullBlob { height } => {
                out.push(TAG_NO_FULL_BLOB);
                out.extend_from_slice(&height.to_be_bytes());
            }
            Observation::NodeError(e) => {
                out.push(TAG_NODE_ERROR);
                let (code, status) = match e {
                    NodeError::HttpStatus(s) => (ERR_HTTP, *s),
                    NodeError::RpcStatus => (ERR_RPC, 0),
                    NodeError::Malformed => (ERR_MALFORMED, 0),
                    NodeError::WrongTx => (ERR_WRONG_TX, 0),
                    NodeError::BadContext => (ERR_BAD_CONTEXT, 0),
                };
                out.push(code);
                out.extend_from_slice(&status.to_be_bytes());
            }
        }
        out
    }

    /// Strict inverse of [`Observation::encode`]. Anything else is `None`.
    pub fn decode(b: &[u8]) -> Option<Observation> {
        let (&version, rest) = b.split_first()?;
        if version != VERSION {
            return None;
        }
        let (&tag, rest) = rest.split_first()?;
        let height =
            |r: &[u8]| -> Option<u64> { Some(u64::from_be_bytes(r.get(..8)?.try_into().ok()?)) };
        let obs = match tag {
            TAG_MINED => {
                let h = height(rest)?;
                let blob = rest[8..].to_vec();
                if h == 0 || blob.is_empty() {
                    return None;
                }
                Observation::Mined { height: h, blob }
            }
            TAG_IN_POOL if rest.is_empty() => Observation::InPool,
            TAG_NOT_FOUND if rest.is_empty() => Observation::NotFound,
            TAG_NO_FULL_BLOB if rest.len() == 8 => Observation::NoFullBlob {
                height: height(rest)?,
            },
            TAG_NODE_ERROR if rest.len() == 3 => {
                let status = u16::from_be_bytes([rest[1], rest[2]]);
                let e = match (rest[0], status) {
                    (ERR_HTTP, s) => NodeError::HttpStatus(s),
                    (ERR_RPC, 0) => NodeError::RpcStatus,
                    (ERR_MALFORMED, 0) => NodeError::Malformed,
                    (ERR_WRONG_TX, 0) => NodeError::WrongTx,
                    (ERR_BAD_CONTEXT, 0) => NodeError::BadContext,
                    _ => return None,
                };
                Observation::NodeError(e)
            }
            _ => return None,
        };
        Some(obs)
    }
}

/// Reads one `get_transactions` response for `txid`.
///
/// `http_status` is the HTTP status code, `body` the raw response body.
pub fn observe(http_status: u16, body: &[u8], txid: &[u8; 32]) -> Observation {
    use Observation::NodeError as E;
    if http_status != 200 {
        return E(NodeError::HttpStatus(http_status));
    }
    let Ok(v) = serde_json::from_slice::<Value>(body) else {
        return E(NodeError::Malformed);
    };
    let Some(obj) = v.as_object() else {
        return E(NodeError::Malformed);
    };
    if obj.get("status").and_then(Value::as_str) != Some("OK") {
        return E(NodeError::RpcStatus);
    }
    let txid_hex = crate::encode_hex(txid);
    let txs = match obj.get("txs") {
        None | Some(Value::Null) => &[][..],
        Some(Value::Array(a)) => a.as_slice(),
        Some(_) => return E(NodeError::Malformed),
    };
    match txs {
        [] => {
            let missed = match obj.get("missed_tx") {
                Some(Value::Array(a)) => a.iter().any(|m| {
                    m.as_str()
                        .is_some_and(|s| s.eq_ignore_ascii_case(&txid_hex))
                }),
                _ => false,
            };
            if missed {
                Observation::NotFound
            } else {
                E(NodeError::Malformed)
            }
        }
        [tx] => observe_tx(tx, &txid_hex),
        _ => E(NodeError::WrongTx),
    }
}

fn observe_tx(tx: &Value, txid_hex: &str) -> Observation {
    use Observation::NodeError as E;
    let Some(t) = tx.as_object() else {
        return E(NodeError::Malformed);
    };
    match t.get("tx_hash").and_then(Value::as_str) {
        Some(h) if h.eq_ignore_ascii_case(txid_hex) => {}
        Some(_) => return E(NodeError::WrongTx),
        None => return E(NodeError::Malformed),
    }
    match t.get("in_pool").and_then(Value::as_bool) {
        Some(true) => return Observation::InPool,
        Some(false) => {}
        None => return E(NodeError::Malformed),
    }
    let height = match t.get("block_height").and_then(Value::as_u64) {
        Some(h) if h > 0 => h,
        _ => return E(NodeError::Malformed),
    };
    let field = |name: &str| t.get(name).and_then(Value::as_str).unwrap_or("");
    let as_hex = field("as_hex");
    if !as_hex.is_empty() {
        return match decode_hex(as_hex) {
            Ok(blob) => Observation::Mined { height, blob },
            Err(_) => E(NodeError::Malformed),
        };
    }
    if !field("pruned_as_hex").is_empty() {
        return Observation::NoFullBlob { height };
    }
    E(NodeError::Malformed)
}

/// The transform as the canister runs it: `context` is the 32-byte txid the
/// canister put into the transform context. Returns the canonical bytes.
pub fn transform(http_status: u16, body: &[u8], context: &[u8]) -> Vec<u8> {
    let obs = match <&[u8; 32]>::try_from(context) {
        Ok(txid) => observe(http_status, body, txid),
        Err(_) => Observation::NodeError(NodeError::BadContext),
    };
    obs.encode()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encoding_round_trips() {
        let all = [
            Observation::Mined {
                height: 2_263_296,
                blob: vec![2, 0, 1],
            },
            Observation::InPool,
            Observation::NotFound,
            Observation::NoFullBlob { height: 7 },
            Observation::NodeError(NodeError::HttpStatus(503)),
            Observation::NodeError(NodeError::RpcStatus),
            Observation::NodeError(NodeError::Malformed),
            Observation::NodeError(NodeError::WrongTx),
            Observation::NodeError(NodeError::BadContext),
        ];
        for o in all {
            assert_eq!(Observation::decode(&o.encode()), Some(o.clone()), "{o:?}");
        }
    }

    #[test]
    fn decode_is_strict() {
        let mined = Observation::Mined {
            height: 5,
            blob: vec![1],
        }
        .encode();
        let mut bad_version = mined.clone();
        bad_version[0] = 2;
        assert_eq!(Observation::decode(&bad_version), None);
        assert_eq!(Observation::decode(&[1, 2, 0]), None); // InPool + trailing
        assert_eq!(Observation::decode(&[1, 9]), None);
        assert_eq!(Observation::decode(&[]), None);
        assert_eq!(Observation::decode(&mined[..9]), None); // height cut
        assert_eq!(Observation::decode(&mined[..10]), None); // empty blob
    }

    #[test]
    fn non_200_and_garbage_are_node_errors() {
        let txid = [1u8; 32];
        assert_eq!(
            observe(503, b"{}", &txid),
            Observation::NodeError(NodeError::HttpStatus(503))
        );
        assert_eq!(
            observe(200, b"not json", &txid),
            Observation::NodeError(NodeError::Malformed)
        );
        assert_eq!(
            observe(200, br#"{"status":"BUSY"}"#, &txid),
            Observation::NodeError(NodeError::RpcStatus)
        );
        assert_eq!(
            transform(200, b"{}", &[0u8; 31]),
            Observation::NodeError(NodeError::BadContext).encode()
        );
    }
}
