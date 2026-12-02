//! Transform, agreement and check on **real** node responses (milestone M2a).
//!
//! `test-vectors/node-responses-2026-12-02.json` holds raw `get_transactions`
//! responses, byte for byte, recorded by `scripts/record-node-responses.py` from
//! our own stagenet node and two public stagenet nodes: the three M1b payments,
//! the M1b coinbase tx, an unknown txid, and one tx recorded while it was in the
//! pool and again after it was mined. Proofs, addresses and Monero's verdicts
//! come from `test-vectors/stagenet-2026-12-02.json` (M1b).
//!
//! Nothing here comes from this crate, so the tests are not circular: heights and
//! blobs are compared with the node's own JSON, verdicts with Monero's.

use proofswap_outcall::{
    agree, check_payment, observe, transform, AgreementError, CheckError, Claim, Observation,
    ProofError, Threshold,
};
use proofswap_xmr_verify::{compute_txid, decode_hex, decode_txid};
use serde_json::{json, Map, Value};
use std::path::PathBuf;

fn repo_file(name: &str) -> Value {
    let p = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("../../test-vectors")
        .join(name);
    let text = std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()));
    serde_json::from_str(&text).unwrap()
}

#[derive(Debug, Clone)]
struct Rec {
    node: String,
    case: String,
    txid: [u8; 32],
    status: u16,
    body: String,
}

fn recorded() -> Vec<Rec> {
    let doc = repo_file("node-responses-2026-12-02.json");
    let recs: Vec<Rec> = doc["responses"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| Rec {
            node: r["node"].as_str().unwrap().to_owned(),
            case: r["case"].as_str().unwrap().to_owned(),
            txid: decode_txid(r["txid"].as_str().unwrap()).unwrap(),
            status: r["http_status"].as_u64().unwrap() as u16,
            body: r["body"].as_str().unwrap().to_owned(),
        })
        .collect();
    // The file must hold every case from our own node and at least one public node.
    for case in [
        "std",
        "sub",
        "multi",
        "coinbase",
        "missing",
        "in_pool",
        "mined_after_pool",
    ] {
        let nodes: Vec<&str> = recs
            .iter()
            .filter(|r| r.case == case)
            .map(|r| r.node.as_str())
            .collect();
        assert!(nodes.contains(&"own"), "{case}: no response from own node");
        assert!(
            nodes.iter().any(|n| *n != "own"),
            "{case}: no response from a public node"
        );
    }
    recs
}

fn of_case<'a>(recs: &'a [Rec], case: &str) -> Vec<&'a Rec> {
    recs.iter().filter(|r| r.case == case).collect()
}

fn tf(r: &Rec) -> Vec<u8> {
    transform(r.status, r.body.as_bytes(), &r.txid)
}

/// The single tx object of a response, as the node sent it.
fn node_tx(r: &Rec) -> Map<String, Value> {
    let v: Value = serde_json::from_str(&r.body).unwrap();
    v["txs"][0].as_object().unwrap().clone()
}

// ---------------------------------------------------------------------------
// Transform on real responses

#[test]
fn transform_reads_what_the_node_says() {
    for r in recorded() {
        let obs = observe(r.status, r.body.as_bytes(), &r.txid);
        match r.case.as_str() {
            "std" | "sub" | "multi" | "mined_after_pool" => {
                let t = node_tx(&r);
                let want = Observation::Mined {
                    height: t["block_height"].as_u64().unwrap(),
                    blob: decode_hex(t["as_hex"].as_str().unwrap()).unwrap(),
                };
                assert_eq!(obs, want, "{} {}", r.node, r.case);
                // The node's blob hashes to the txid we asked for.
                let Observation::Mined { blob, .. } = obs else {
                    unreachable!()
                };
                assert_eq!(
                    compute_txid(&blob).unwrap(),
                    r.txid,
                    "{} {}",
                    r.node,
                    r.case
                );
            }
            "coinbase" => {
                let t = node_tx(&r);
                assert_eq!(t["as_hex"], "", "recorded coinbase has as_hex");
                assert_ne!(t["pruned_as_hex"], "");
                assert_eq!(
                    obs,
                    Observation::NoFullBlob {
                        height: t["block_height"].as_u64().unwrap()
                    },
                    "{}",
                    r.node
                );
            }
            "missing" => assert_eq!(obs, Observation::NotFound, "{}", r.node),
            "in_pool" => {
                assert_eq!(node_tx(&r)["in_pool"], true);
                assert_eq!(obs, Observation::InPool, "{}", r.node);
            }
            other => panic!("unknown case {other}"),
        }
    }
}

#[test]
fn own_and_public_nodes_give_identical_transform_output() {
    let recs = recorded();
    for case in [
        "std",
        "sub",
        "multi",
        "coinbase",
        "missing",
        "in_pool",
        "mined_after_pool",
    ] {
        let rs = of_case(&recs, case);
        let first = tf(rs[0]);
        for r in &rs[1..] {
            assert_eq!(tf(r), first, "{case}: {} vs {}", r.node, rs[0].node);
        }
    }
}

/// Re-serialises a JSON object with keys in reverse order and different spacing.
fn reorder(v: &Value) -> String {
    match v {
        Value::Object(m) => {
            let parts: Vec<String> = m
                .iter()
                .rev()
                .map(|(k, v)| format!("{} :  {}", serde_json::to_string(k).unwrap(), reorder(v)))
                .collect();
            format!("{{\n\t{}\n}}", parts.join(" ,\n\t"))
        }
        Value::Array(a) => {
            let parts: Vec<String> = a.iter().map(reorder).collect();
            format!("[ {} ]", parts.join(" , "))
        }
        other => serde_json::to_string(other).unwrap(),
    }
}

/// Every way a response may differ between replicas, or between calls, while
/// the facts about the tx stay the same. A field the response does not have is
/// skipped.
fn volatile_variants(body: &str) -> Vec<(&'static str, String)> {
    let orig: Value = serde_json::from_str(body).unwrap();
    let mut out = Vec::new();
    let top: [(&str, Value); 3] = [
        ("credits", json!(123456)),
        ("top_hash", json!("aa".repeat(32))),
        ("untrusted", json!(true)),
    ];
    for (k, val) in top {
        let mut v = orig.clone();
        assert!(v.get(k).is_some(), "recorded response has no {k}");
        v[k] = val;
        out.push((k, v.to_string()));
    }
    let mut v = orig.clone();
    v.as_object_mut().unwrap().remove("txs_as_hex");
    out.push(("txs_as_hex removed", v.to_string()));
    let mut v = orig.clone();
    v["extra_unknown_field"] = json!({"x": [1, 2, 3]});
    out.push(("unknown field added", v.to_string()));
    out.push(("key order and whitespace", reorder(&orig)));
    if orig.get("txs").is_some() {
        let tx_fields: [(&str, Value); 10] = [
            ("confirmations", json!(999_999)),
            ("block_timestamp", json!(1)),
            ("double_spend_seen", json!(true)),
            ("output_indices", json!([1, 2, 3])),
            ("prunable_hash", json!("bb".repeat(32))),
            ("prunable_as_hex", json!("cc")),
            ("as_json", json!("{}")),
            ("received_timestamp", json!(1_796_000_000u64)),
            ("relayed", json!(false)),
            ("pruned_as_hex", json!("dd")),
        ];
        for (k, val) in tx_fields {
            let mut v = orig.clone();
            let tx = v["txs"][0].as_object_mut().unwrap();
            if !tx.contains_key(k) {
                continue;
            }
            // pruned_as_hex is a fact when as_hex is empty (coinbase); only vary it
            // where the full blob is present.
            if k == "pruned_as_hex" && tx["as_hex"] == "" {
                continue;
            }
            tx.insert(k.to_owned(), val);
            out.push((k, v.to_string()));
        }
        let mut v = orig.clone();
        let tx = v["txs"][0].as_object_mut().unwrap();
        if let Some(h) = tx.get("tx_hash").and_then(Value::as_str) {
            let upper = h.to_ascii_uppercase();
            tx.insert("tx_hash".into(), json!(upper));
            out.push(("tx_hash upper case", v.to_string()));
        }
    }
    out
}

#[test]
fn volatile_fields_do_not_change_transform_output() {
    let recs = recorded();
    let mut checked = 0;
    let mut seen_fields = std::collections::BTreeSet::new();
    for r in &recs {
        let want = tf(r);
        for (what, body) in volatile_variants(&r.body) {
            assert_ne!(body, r.body, "{what}: variant identical to the original");
            let got = transform(r.status, body.as_bytes(), &r.txid);
            assert_eq!(
                got, want,
                "{} {}: '{what}' changed the transform output",
                r.node, r.case
            );
            seen_fields.insert(what);
            checked += 1;
        }
    }
    // Make sure the volatile fields of real responses were really exercised.
    for f in [
        "credits",
        "top_hash",
        "untrusted",
        "confirmations",
        "block_timestamp",
        "double_spend_seen",
        "output_indices",
        "prunable_hash",
        "received_timestamp",
        "relayed",
        "txs_as_hex removed",
        "key order and whitespace",
    ] {
        assert!(seen_fields.contains(f), "variant {f} never applied");
    }
    assert!(checked > 100, "only {checked} variants checked");
}

/// The other direction: the transform must not be blind. Changing a fact changes
/// the output.
#[test]
fn facts_change_transform_output() {
    let recs = recorded();
    let r = of_case(&recs, "std")[0];
    let orig: Value = serde_json::from_str(&r.body).unwrap();
    let base = tf(r);
    let mut cases: Vec<(&str, Value)> = Vec::new();
    let mut v = orig.clone();
    v["txs"][0]["block_height"] = json!(2_263_297);
    cases.push(("block_height", v));
    let mut v = orig.clone();
    let hex = v["txs"][0]["as_hex"].as_str().unwrap().to_owned();
    let flipped = format!(
        "{}{}",
        &hex[..hex.len() - 1],
        if hex.ends_with('0') { "1" } else { "0" }
    );
    v["txs"][0]["as_hex"] = json!(flipped);
    cases.push(("as_hex", v));
    let mut v = orig.clone();
    v["txs"][0]["in_pool"] = json!(true);
    cases.push(("in_pool", v));
    for (what, v) in cases {
        let got = transform(r.status, v.to_string().as_bytes(), &r.txid);
        assert_ne!(got, base, "{what} did not change the output");
    }
}

/// The real pool → mined flip of one tx: before and after give different bytes,
/// so replicas that see different states cannot reach consensus on a mix.
#[test]
fn pool_to_mined_flip_gives_different_bytes() {
    let recs = recorded();
    let pool = of_case(&recs, "in_pool");
    let mined = of_case(&recs, "mined_after_pool");
    assert_eq!(pool[0].txid, mined[0].txid);
    assert_ne!(tf(pool[0]), tf(mined[0]));
    assert_eq!(Observation::decode(&tf(pool[0])), Some(Observation::InPool));
}

// ---------------------------------------------------------------------------
// Agreement on real transformed responses

fn t32() -> Threshold {
    Threshold::new(3, 2).unwrap()
}

fn bodies(recs: &[&Rec]) -> Vec<Vec<u8>> {
    recs.iter().map(|r| tf(r)).collect()
}

fn refs(v: &[Option<Vec<u8>>]) -> Vec<Option<&[u8]>> {
    v.iter().map(|o| o.as_deref()).collect()
}

#[test]
fn agreement_three_equal() {
    let recs = recorded();
    let b = bodies(&of_case(&recs, "std"));
    let all: Vec<Option<Vec<u8>>> = b.into_iter().take(3).map(Some).collect();
    let got = agree(&refs(&all), t32()).unwrap();
    assert!(matches!(
        got,
        Observation::Mined {
            height: 2_263_296,
            ..
        }
    ));
}

#[test]
fn agreement_two_equal_one_different() {
    let recs = recorded();
    let std = bodies(&of_case(&recs, "std"));
    let missing = tf(of_case(&recs, "missing")[0]);
    // One node claims it does not know the tx.
    let v = vec![Some(std[0].clone()), Some(missing), Some(std[2].clone())];
    let got = agree(&refs(&v), t32()).unwrap();
    assert!(matches!(got, Observation::Mined { .. }));
    // One node is unreachable.
    let v = vec![None, Some(std[1].clone()), Some(std[2].clone())];
    assert!(agree(&refs(&v), t32()).is_ok());
}

#[test]
fn agreement_all_different_is_rejected() {
    let recs = recorded();
    let v = vec![
        Some(tf(of_case(&recs, "std")[0])),
        Some(tf(of_case(&recs, "missing")[1])),
        Some(tf(of_case(&recs, "sub")[2])),
    ];
    assert_eq!(
        agree(&refs(&v), t32()),
        Err(AgreementError::NoAgreement {
            responses: 3,
            best: 1,
            needed: 2
        })
    );
    // Same tx, different heights (as in a reorg between two nodes' answers).
    let r = of_case(&recs, "std")[0];
    let mut v2: Value = serde_json::from_str(&r.body).unwrap();
    v2["txs"][0]["block_height"] = json!(2_263_297);
    let other = transform(200, v2.to_string().as_bytes(), &r.txid);
    let v = vec![
        Some(tf(r)),
        Some(other),
        Some(tf(of_case(&recs, "in_pool")[0])),
    ];
    assert!(matches!(
        agree(&refs(&v), t32()),
        Err(AgreementError::NoAgreement { .. })
    ));
}

#[test]
fn agreement_too_few_responses_is_rejected() {
    let recs = recorded();
    let std = tf(of_case(&recs, "std")[0]);
    let v = vec![Some(std.clone()), None, None];
    assert_eq!(
        agree(&refs(&v), t32()),
        Err(AgreementError::NotEnoughResponses {
            responses: 1,
            needed: 2
        })
    );
    // Node errors do not count as answers either.
    let busy = transform(200, br#"{"status":"BUSY"}"#, &[0u8; 32]);
    let http = transform(503, b"", &[0u8; 32]);
    let v = vec![Some(std), Some(busy), Some(http)];
    assert_eq!(
        agree(&refs(&v), t32()),
        Err(AgreementError::NotEnoughResponses {
            responses: 1,
            needed: 2
        })
    );
}

// ---------------------------------------------------------------------------
// Recorded responses → transform → agreement → check (verifier)

struct Vector {
    txid: [u8; 32],
    address: String,
    message: String,
    proof: String,
    min_amount: u64,
}

fn vector(name: &str) -> Vector {
    let doc = repo_file("stagenet-2026-12-02.json");
    let v = doc["vectors"]
        .as_array()
        .unwrap()
        .iter()
        .find(|v| v["name"] == name)
        .unwrap_or_else(|| panic!("no vector {name}"));
    Vector {
        txid: decode_txid(v["txid"].as_str().unwrap()).unwrap(),
        address: v["address"].as_str().unwrap().to_owned(),
        message: v["message"].as_str().unwrap().to_owned(),
        proof: v["proof"].as_str().unwrap().to_owned(),
        min_amount: v["min_amount"].as_u64().unwrap(),
    }
}

fn run(v: &Vector, bodies: &[Option<Vec<u8>>]) -> Result<(u64, u64), CheckError> {
    let claim = Claim {
        txid: v.txid,
        payee_address: &v.address,
        message: &v.message,
        proof: &v.proof,
        min_amount: v.min_amount,
    };
    check_payment(agree(&refs(bodies), t32()), &claim).map(|c| (c.height, c.payment.received))
}

fn three(recs: &[Rec], case: &str) -> Vec<Option<Vec<u8>>> {
    let rs = of_case(recs, case);
    assert_eq!(rs.len(), 3, "{case}");
    rs.iter().map(|r| Some(tf(r))).collect()
}

#[test]
fn end_to_end_payments_match_monero() {
    let recs = recorded();
    for (name, case, received) in [
        ("std_ok", "std", 10_000_000_000u64),
        ("sub_ok", "sub", 5_000_000_000),
        ("multi_sub_ok", "multi", 2_000_000_000),
        ("multi_std_ok", "multi", 2_500_000_000),
    ] {
        let got = run(&vector(name), &three(&recs, case)).unwrap();
        assert_eq!(got, (2_263_296, received), "{name}");
    }
}

#[test]
fn end_to_end_negative_cases() {
    let recs = recorded();
    let err = |name: &str, case: &str| {
        run(&vector(name), &three(&recs, case))
            .unwrap_err()
            .proof_error()
    };
    assert_eq!(err("std_wrong_message", "std"), ProofError::InvalidProof);
    assert_eq!(err("std_wrong_address", "std"), ProofError::InvalidProof);
    assert_eq!(err("std_v1_header", "std"), ProofError::InvalidProof);
    assert_eq!(
        err("std_insufficient", "std"),
        ProofError::InsufficientAmount {
            got: 10_000_000_000,
            need: 10_000_000_001
        }
    );
    assert_eq!(err("sub_as_standard", "sub"), ProofError::InvalidProof);
    // The claim names the sub payment's txid, the nodes return the std blob
    // (as for a lying majority answering a different tx).
    let mut v = vector("std_ok");
    v.txid = vector("sub_ok").txid;
    let std_bodies: Vec<Option<Vec<u8>>> = of_case(&recs, "std")
        .iter()
        .map(|r| Some(transform(r.status, r.body.as_bytes(), &r.txid)))
        .collect();
    assert_eq!(run(&v, &std_bodies).unwrap_err(), CheckError::TxidMismatch);
}

/// Coinbase (node returns only `pruned_as_hex`): rejected as unsupported.
#[test]
fn end_to_end_coinbase_is_unsupported() {
    let recs = recorded();
    let e = run(&vector("coinbase_unsupported"), &three(&recs, "coinbase")).unwrap_err();
    assert_eq!(e, CheckError::NoFullBlob { height: 2_263_287 });
    assert_eq!(e.proof_error(), ProofError::UnsupportedTx);
    assert!(!e.is_retryable());
}

/// A tampered blob that still parses, agreed by t nodes: TxidMismatch.
#[test]
fn end_to_end_tampered_blob_is_txid_mismatch() {
    let recs = recorded();
    let r = of_case(&recs, "std")[0];
    let t = node_tx(r);
    let blob = decode_hex(t["as_hex"].as_str().unwrap()).unwrap();
    // The last byte whose flip still gives a parseable transaction.
    let tampered = (0..blob.len())
        .rev()
        .map(|i| {
            let mut b = blob.clone();
            b[i] ^= 0x01;
            b
        })
        .find(|b| compute_txid(b).is_ok())
        .expect("some byte can be flipped");
    assert_ne!(compute_txid(&tampered).unwrap(), r.txid);
    let mut v: Value = serde_json::from_str(&r.body).unwrap();
    v["txs"][0]["as_hex"] = json!(proofswap_outcall::encode_hex(&tampered));
    let bad = transform(200, v.to_string().as_bytes(), &r.txid);
    let bodies = vec![Some(bad.clone()), Some(bad), Some(tf(r))];
    let e = run(&vector("std_ok"), &bodies).unwrap_err();
    assert_eq!(e, CheckError::TxidMismatch);
    assert_eq!(e.proof_error(), ProofError::TxidMismatch);
}

#[test]
fn end_to_end_missing_and_pool() {
    let recs = recorded();
    let mut v = vector("std_ok");
    v.txid = of_case(&recs, "missing")[0].txid;
    let e = run(&v, &three(&recs, "missing")).unwrap_err();
    assert_eq!(e.proof_error(), ProofError::TxNotFound);

    let mut v = vector("std_ok");
    v.txid = of_case(&recs, "in_pool")[0].txid;
    let e = run(&v, &three(&recs, "in_pool")).unwrap_err();
    assert_eq!(e, CheckError::TxNotMined);
    assert_eq!(e.proof_error(), ProofError::TxNotMined);
    assert!(e.is_retryable());

    // Two nodes still see it in the pool, one already mined: the pool answer wins
    // (t = 2), never a mined answer built from mixed parts.
    let pool = three(&recs, "in_pool");
    let mined = three(&recs, "mined_after_pool");
    let mixed = vec![pool[0].clone(), mined[1].clone(), pool[2].clone()];
    assert_eq!(run(&v, &mixed).unwrap_err(), CheckError::TxNotMined);
    // One pool, one mined, one unreachable: no agreement, retry later.
    let mixed = vec![pool[0].clone(), mined[1].clone(), None];
    let e = run(&v, &mixed).unwrap_err();
    assert_eq!(e.proof_error(), ProofError::RpcDisagreement);
    assert!(e.is_retryable());
}

#[test]
fn end_to_end_disagreement_and_silence() {
    let recs = recorded();
    let v = vector("std_ok");
    let std = three(&recs, "std");
    let missing = three(&recs, "missing");
    let in_pool = three(&recs, "in_pool");
    let e = run(
        &v,
        &[std[0].clone(), missing[1].clone(), in_pool[2].clone()],
    )
    .unwrap_err();
    assert_eq!(e.proof_error(), ProofError::RpcDisagreement);
    let e = run(&v, &[std[0].clone(), None, None]).unwrap_err();
    assert_eq!(e.proof_error(), ProofError::RpcUnavailable);
}
