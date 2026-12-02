//! ProofSwap backend canister, milestone M2a: the outcall layer only.
//!
//! What is here: HTTPS outcalls `POST /get_transactions` to k Monero stagenet
//! nodes, the transform (`transform_tx`), t-of-k agreement, txid recomputation and
//! the OutProof check from `proofswap-xmr-verify`. All logic lives in
//! `proofswap-outcall` as plain functions; this file is the IC glue.
//!
//! What is not here yet: orderbook, escrow, timers, R4, R5 (milestone M3+). The
//! `debug_*` methods exist only to exercise the outcall layer on a local replica.
//! They are restricted to controllers and are not part of the protocol.

use candid::{CandidType, Deserialize, Nat};
use ic_cdk::api::{is_controller, msg_caller, performance_counter};
use ic_cdk_management_canister::{
    transform_context_from_query, HttpMethod, HttpRequest, HttpRequestResult, TransformArgs,
};
use proofswap_outcall::{
    agree, check_payment, request_body, request_url, transform, CheckError, Claim, NodeError,
    Observation, ProofError, Threshold,
};
use proofswap_xmr_verify::decode_txid;
use std::cell::RefCell;

/// Default t.
pub const DEFAULT_THRESHOLD: u8 = 2;
/// Largest tx blob the default response limit covers. The largest stagenet tx in
/// the three days before 2026-12-02 (heights 2261162..=2263322, 3853 txs) was
/// 129,955 bytes; the median 1,646.
pub const DEFAULT_MAX_BLOB_BYTES: u64 = 150_000;
/// A `get_transactions` response holds the blob twice as hex (`as_hex` and the
/// deprecated `txs_as_hex`), so about 4 bytes per blob byte, plus about 600 bytes
/// of JSON. 4 KiB of slack.
pub const DEFAULT_MAX_RESPONSE_BYTES: u64 = 4 * DEFAULT_MAX_BLOB_BYTES + 4_096;
/// The system's hard limit for `max_response_bytes`.
pub const MAX_RESPONSE_BYTES_LIMIT: u64 = 2_000_000;

const TRANSFORM_METHOD: &str = "transform_tx";

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct InitArgs {
    /// Base URLs of the k nodes, e.g. `https://node.example:38089`.
    pub nodes: Vec<String>,
    /// t; default 2. Must satisfy `2t > k`.
    pub threshold: Option<u8>,
    /// Default [`DEFAULT_MAX_RESPONSE_BYTES`].
    pub max_response_bytes: Option<u64>,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Config {
    pub nodes: Vec<String>,
    pub threshold: u8,
    pub max_response_bytes: u64,
}

impl Config {
    pub fn from_init(args: InitArgs) -> Result<Config, String> {
        let threshold = args.threshold.unwrap_or(DEFAULT_THRESHOLD);
        Threshold::new(args.nodes.len(), threshold as usize).map_err(|e| e.to_string())?;
        for (i, n) in args.nodes.iter().enumerate() {
            if !(n.starts_with("https://") || n.starts_with("http://")) {
                return Err(format!("node {n}: not an http(s) URL"));
            }
            if args.nodes[..i].contains(n) {
                return Err(format!("node {n} listed twice"));
            }
        }
        let max_response_bytes = args
            .max_response_bytes
            .unwrap_or(DEFAULT_MAX_RESPONSE_BYTES);
        if max_response_bytes == 0 || max_response_bytes > MAX_RESPONSE_BYTES_LIMIT {
            return Err(format!(
                "max_response_bytes must be in 1..={MAX_RESPONSE_BYTES_LIMIT}"
            ));
        }
        Ok(Config {
            nodes: args.nodes,
            threshold,
            max_response_bytes,
        })
    }

    fn threshold(&self) -> Threshold {
        Threshold::new(self.nodes.len(), self.threshold as usize).expect("checked at init")
    }
}

thread_local! {
    static CONFIG: RefCell<Option<Config>> = const { RefCell::new(None) };
}

fn config_or_trap() -> Config {
    CONFIG
        .with(|c| c.borrow().clone())
        .expect("canister not initialised")
}

fn set_config(args: InitArgs) {
    let cfg = Config::from_init(args).unwrap_or_else(|e| ic_cdk::trap(format!("init: {e}")));
    CONFIG.with(|c| *c.borrow_mut() = Some(cfg));
}

#[ic_cdk::init]
fn init(args: InitArgs) {
    set_config(args);
}

/// No stable state yet: the configuration is passed again on upgrade.
#[ic_cdk::post_upgrade]
fn post_upgrade(args: InitArgs) {
    set_config(args);
}

#[ic_cdk::query]
fn config() -> Config {
    config_or_trap()
}

/// The outcall transform. Every replica runs it on its own response; consensus
/// needs byte-identical outputs. Status is fixed to 200 and headers are dropped;
/// the body is the canonical observation (see `proofswap_outcall::transform`).
#[ic_cdk::query]
fn transform_tx(args: TransformArgs) -> HttpRequestResult {
    let status = u16::try_from(&args.response.status.0).unwrap_or(0);
    HttpRequestResult {
        status: Nat::from(200u16),
        headers: vec![],
        body: transform(status, &args.response.body, &args.context),
    }
}

// ---------------------------------------------------------------------------
// Debug / test methods (M2a only, controllers only)

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum NodeOutcome {
    Mined { height: u64, blob_bytes: u64 },
    InPool,
    NotFound,
    NoFullBlob { height: u64 },
    NodeError(String),
    OutcallFailed(String),
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct NodeReport {
    pub node: String,
    pub outcome: NodeOutcome,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct FetchReport {
    pub per_node: Vec<NodeReport>,
    pub agreed: Result<NodeOutcome, String>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct DebugCheckArgs {
    /// Hex txid.
    pub txid: String,
    pub payee_address: String,
    /// In the protocol the canister builds the message itself (SPEC §6.1). This
    /// debug method takes it as input.
    pub message: String,
    pub proof: String,
    /// Piconero.
    pub min_amount: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct CheckedPayment {
    pub height: u64,
    pub received: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum CandidProofError {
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
    BadInput(String),
}

impl From<ProofError> for CandidProofError {
    fn from(e: ProofError) -> Self {
        match e {
            ProofError::TxNotFound => Self::TxNotFound,
            ProofError::TxNotMined => Self::TxNotMined,
            ProofError::TxidMismatch => Self::TxidMismatch,
            ProofError::InvalidProof => Self::InvalidProof,
            ProofError::WrongMessage => Self::WrongMessage,
            ProofError::InsufficientAmount { got, need } => Self::InsufficientAmount { got, need },
            ProofError::UnlockTimeSet => Self::UnlockTimeSet,
            ProofError::TooOld => Self::TooOld,
            ProofError::TxidReused => Self::TxidReused,
            ProofError::UnsupportedTx => Self::UnsupportedTx,
            ProofError::RpcDisagreement => Self::RpcDisagreement,
            ProofError::RpcUnavailable => Self::RpcUnavailable,
        }
    }
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct DebugCheckResult {
    pub result: Result<CheckedPayment, CandidProofError>,
    /// Human-readable cause, for debugging.
    pub detail: String,
    pub per_node: Vec<NodeReport>,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct TransformMeasurement {
    pub output: Vec<u8>,
    pub instructions: u64,
}

fn require_controller() {
    if !is_controller(&msg_caller()) {
        ic_cdk::trap("debug methods are restricted to controllers");
    }
}

fn outcome(body: &Result<Vec<u8>, String>) -> NodeOutcome {
    match body {
        Err(e) => NodeOutcome::OutcallFailed(e.clone()),
        Ok(b) => match Observation::decode(b) {
            None => NodeOutcome::NodeError("undecodable transform output".into()),
            Some(o) => observation_outcome(&o),
        },
    }
}

fn observation_outcome(o: &Observation) -> NodeOutcome {
    match o {
        Observation::Mined { height, blob } => NodeOutcome::Mined {
            height: *height,
            blob_bytes: blob.len() as u64,
        },
        Observation::InPool => NodeOutcome::InPool,
        Observation::NotFound => NodeOutcome::NotFound,
        Observation::NoFullBlob { height } => NodeOutcome::NoFullBlob { height: *height },
        Observation::NodeError(e) => NodeOutcome::NodeError(node_error_text(e)),
    }
}

fn node_error_text(e: &NodeError) -> String {
    format!("{e:?}")
}

/// One outcall per node, one after the other. Each outcall goes through replica
/// consensus on its own; a failed one (including "no consensus") is `Err`.
async fn fetch_all(cfg: &Config, txid: &[u8; 32]) -> Vec<Result<Vec<u8>, String>> {
    let mut out = Vec::with_capacity(cfg.nodes.len());
    for node in &cfg.nodes {
        let req = HttpRequest::new(request_url(node))
            .with_method(HttpMethod::POST)
            .with_header("Content-Type", "application/json")
            .with_body(request_body(txid))
            .with_max_response_bytes(cfg.max_response_bytes)
            .with_transform(transform_context_from_query(
                TRANSFORM_METHOD.to_owned(),
                txid.to_vec(),
            ));
        out.push(req.send().await.map(|r| r.body).map_err(|e| e.to_string()));
    }
    out
}

fn reports(cfg: &Config, bodies: &[Result<Vec<u8>, String>]) -> Vec<NodeReport> {
    cfg.nodes
        .iter()
        .zip(bodies)
        .map(|(node, b)| NodeReport {
            node: node.clone(),
            outcome: outcome(b),
        })
        .collect()
}

fn agreed(
    cfg: &Config,
    bodies: &[Result<Vec<u8>, String>],
) -> Result<Observation, proofswap_outcall::AgreementError> {
    let refs: Vec<Option<&[u8]>> = bodies.iter().map(|b| b.as_deref().ok()).collect();
    agree(&refs, cfg.threshold())
}

/// DEBUG (M2a): fetch one txid from all k nodes and show each node's
/// transformed answer and the t-of-k result. Controllers only.
#[ic_cdk::update]
async fn debug_fetch_tx(txid: String) -> FetchReport {
    require_controller();
    let cfg = config_or_trap();
    let Ok(txid) = decode_txid(&txid) else {
        ic_cdk::trap("txid must be 64 hex characters");
    };
    let bodies = fetch_all(&cfg, &txid).await;
    FetchReport {
        per_node: reports(&cfg, &bodies),
        agreed: agreed(&cfg, &bodies)
            .map(|o| observation_outcome(&o))
            .map_err(|e| format!("{e:?}")),
    }
}

/// DEBUG (M2a): the full payment check for one claim: outcalls, transform,
/// t-of-k agreement, txid recomputation, OutProof verification (R1, R2, R3, R6).
/// Not `submit_proof`: no order, no R4/R5, message taken from the caller.
/// Controllers only.
#[ic_cdk::update]
async fn debug_check_payment(args: DebugCheckArgs) -> DebugCheckResult {
    require_controller();
    let cfg = config_or_trap();
    let Ok(txid) = decode_txid(&args.txid) else {
        return DebugCheckResult {
            result: Err(CandidProofError::BadInput(
                "txid must be 64 hex characters".into(),
            )),
            detail: String::new(),
            per_node: vec![],
        };
    };
    let bodies = fetch_all(&cfg, &txid).await;
    let claim = Claim {
        txid,
        payee_address: &args.payee_address,
        message: &args.message,
        proof: &args.proof,
        min_amount: args.min_amount,
    };
    let (result, detail) = match check_payment(agreed(&cfg, &bodies), &claim) {
        Ok(c) => (
            Ok(CheckedPayment {
                height: c.height,
                received: c.payment.received,
            }),
            String::new(),
        ),
        Err(e) => (Err(e.proof_error().into()), detail_text(&e)),
    };
    DebugCheckResult {
        result,
        detail,
        per_node: reports(&cfg, &bodies),
    }
}

fn detail_text(e: &CheckError) -> String {
    match e {
        CheckError::Verify(v) => v.to_string(),
        other => format!("{other:?}"),
    }
}

/// DEBUG (M2a): run the transform on a given response inside the canister and
/// count its instructions (input for the cycles estimate). Anyone may call it;
/// it is a query on caller-supplied data.
#[ic_cdk::query]
fn debug_transform(status: u16, body: Vec<u8>, txid: Vec<u8>) -> TransformMeasurement {
    let before = performance_counter(0);
    let output = transform(status, &body, &txid);
    let instructions = performance_counter(0) - before;
    TransformMeasurement {
        output,
        instructions,
    }
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct OutcallUsage {
    pub request_bytes: u64,
    pub raw_response_bytes: u64,
    pub transformed_response_bytes: u64,
    pub roundtrip_ms: u64,
    pub transform_instructions: u64,
    /// For the pricing-version-1 figure only.
    pub max_response_bytes: u64,
}

#[derive(CandidType, Deserialize, Clone, Debug)]
pub struct OutcallCost {
    pub subnet_nodes: u32,
    /// `ic0.cost_http_request_v2` for a fully replicated outcall with this usage.
    pub v2_cycles: Nat,
    /// `ic0.cost_http_request` (pricing version 1, charged on `max_response_bytes`).
    pub v1_cycles: Nat,
}

/// DEBUG (M2a): ask the system what one outcall with the given usage costs on
/// this subnet (input for the cycles estimate). Anyone may call it.
#[ic_cdk::query]
fn debug_outcall_cost(u: OutcallUsage) -> OutcallCost {
    use ic_cdk_management_canister::{
        cost_http_request_v2, CostHttpRequestV2Args, HttpOutcallType,
    };
    let v2 = cost_http_request_v2(&CostHttpRequestV2Args {
        request_bytes: u.request_bytes,
        http_roundtrip_time_ms: u.roundtrip_ms,
        raw_response_bytes: u.raw_response_bytes,
        transformed_response_bytes: u.transformed_response_bytes,
        transform_instructions: u.transform_instructions,
        outcall_type: Some(HttpOutcallType::FullyReplicated(candid::Reserved)),
    });
    OutcallCost {
        subnet_nodes: ic_cdk::api::subnet_self_node_count(),
        v2_cycles: Nat::from(v2),
        v1_cycles: Nat::from(ic_cdk::api::cost_http_request(
            u.request_bytes,
            u.max_response_bytes,
        )),
    }
}

ic_cdk::export_candid!();

#[cfg(test)]
mod tests {
    use super::*;
    use candid_parser::utils::{service_equal, CandidSource};

    #[test]
    fn candid_file_matches_the_code() {
        let path = concat!(env!("CARGO_MANIFEST_DIR"), "/proofswap_backend.did");
        let file = std::fs::read_to_string(path).unwrap();
        service_equal(
            CandidSource::Text(&__export_service()),
            CandidSource::Text(&file),
        )
        .expect("proofswap_backend.did differs from the exported interface");
    }

    fn args(nodes: &[&str], t: Option<u8>) -> InitArgs {
        InitArgs {
            nodes: nodes.iter().map(|s| s.to_string()).collect(),
            threshold: t,
            max_response_bytes: None,
        }
    }

    #[test]
    fn config_defaults_and_rules() {
        let c = Config::from_init(args(&["https://a", "https://b", "https://c"], None)).unwrap();
        assert_eq!(c.threshold, 2);
        assert_eq!(c.max_response_bytes, 604_096);
        assert!(Config::from_init(args(&["https://a", "https://b"], Some(1))).is_err());
        assert!(Config::from_init(args(&["https://a", "https://a", "https://c"], None)).is_err());
        assert!(Config::from_init(args(&["ftp://a", "https://b", "https://c"], None)).is_err());
        assert!(Config::from_init(args(&[], None)).is_err());
        let mut a = args(&["https://a"], Some(1));
        a.max_response_bytes = Some(2_000_001);
        assert!(Config::from_init(a).is_err());
    }
}
