//! Stagenet test vectors from `monero-wallet-rpc` (milestone M1b).
//!
//! The vectors in `test-vectors/stagenet-*.json` are written by
//! `scripts/gen-test-vectors.py`. Every verdict in them comes from Monero itself:
//! `check_tx_proof` of `monero-wallet-rpc` for the proof, and the daemon's own
//! decoding of the blob for the txid, `unlock_time`, the RingCT type, the output
//! count and the block height. None of it comes from this crate, so these tests
//! are not circular.
//!
//! For each vector this test
//! 1. derives the expected outcome from Monero's verdicts only, by applying the
//!    acceptance rules of SPEC §6.3 in the order `verify_payment` checks them,
//! 2. checks that the `expect` field written by the generator agrees with that,
//! 3. checks that `verify_payment` returns the same outcome (as SPEC §8 `ProofError`),
//! 4. where Monero ran `check_tx_proof` on a V2 proof, checks R1 alone:
//!    `check_out_proof` must give the same `good` and the same `received`,
//! 5. compares the crate's parse of the blob with the daemon's decoding.
//!
//! `PROOFSWAP_STAGENET_VECTORS=<file>` replaces the committed files with one file;
//! the sabotage probes use it to show the test turns red on a falsified vector.

use proofswap_xmr_verify::{
    check_out_proof, check_r4_mined_after_lock, check_r5_txid_unused, decode_hex, decode_txid,
    parse_out_proof, parse_stagenet_address, parse_transaction, verify_payment, PaymentClaim,
    ProofErrorKind, Unsupported, VerifyError,
};
use serde_json::Value;
use std::collections::BTreeSet;
use std::path::PathBuf;

/// Cases the generator must have produced. A file without one of them fails, so
/// a vector cannot silently disappear. The only exception is a case the file lists
/// under `not_producible` together with Monero's refusal message: `unlock_time != 0`
/// cannot be created with monero-wallet-rpc v0.18.5.4.
const REQUIRED: &[&str] = &[
    "std_ok",
    "std_wrong_message",
    "std_wrong_address",
    "std_v1_header",
    "std_insufficient",
    "std_txid_mismatch",
    "sub_ok",
    "sub_as_standard",
    "multi_sub_ok",
    "multi_std_ok",
    "unlock_time_set",
    "coinbase_unsupported",
];

#[derive(Debug, Clone, PartialEq, Eq)]
enum Outcome {
    Ok(u64),
    Err(ProofErrorKind),
}

fn vector_files() -> Vec<PathBuf> {
    if let Ok(p) = std::env::var("PROOFSWAP_STAGENET_VECTORS") {
        return vec![PathBuf::from(p)];
    }
    let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../test-vectors");
    let mut files: Vec<PathBuf> = std::fs::read_dir(&dir)
        .unwrap_or_else(|e| panic!("cannot read {}: {e}", dir.display()))
        .map(|e| e.unwrap().path())
        .filter(|p| {
            let name = p.file_name().unwrap().to_string_lossy().into_owned();
            name.starts_with("stagenet-") && name.ends_with(".json")
        })
        .collect();
    files.sort();
    files
}

fn load() -> Vec<(PathBuf, Value)> {
    let files = vector_files();
    assert!(!files.is_empty(), "no stagenet vector file found");
    files
        .into_iter()
        .map(|p| {
            let text = std::fs::read_to_string(&p).unwrap();
            let doc: Value = serde_json::from_str(&text).unwrap();
            assert_eq!(doc["network"], "stagenet", "{}", p.display());
            (p, doc)
        })
        .collect()
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str()
        .unwrap_or_else(|| panic!("missing string {k} in {v}"))
}

fn u(v: &Value, k: &str) -> u64 {
    v[k].as_u64()
        .unwrap_or_else(|| panic!("missing integer {k} in {v}"))
}

fn kind(name: &str, e: &Value) -> ProofErrorKind {
    match name {
        "InvalidProof" => ProofErrorKind::InvalidProof,
        "TxidMismatch" => ProofErrorKind::TxidMismatch,
        "UnlockTimeSet" => ProofErrorKind::UnlockTimeSet,
        "UnsupportedTx" => ProofErrorKind::UnsupportedTx,
        "InsufficientAmount" => ProofErrorKind::InsufficientAmount {
            got: u(e, "got"),
            need: u(e, "need"),
        },
        other => panic!("unknown expected error {other}"),
    }
}

/// The `expect` field as written by the generator.
fn declared(v: &Value) -> Outcome {
    let e = &v["expect"];
    match e.get("ok") {
        Some(n) => Outcome::Ok(n.as_u64().unwrap()),
        None => Outcome::Err(kind(s(e, "error"), e)),
    }
}

/// The outcome that follows from Monero's verdicts alone, rules in the order
/// `verify_payment` applies them: R6, txid, R3, R1, R2.
fn from_monero(v: &Value, tx: &Value) -> Outcome {
    let m = &tx["monero"];
    let rct_type = m["rct_type"].as_u64();
    if m["coinbase"].as_bool().unwrap() || u(m, "version") != 2 || rct_type != Some(6) {
        return Outcome::Err(ProofErrorKind::UnsupportedTx);
    }
    if s(m, "tx_hash") != s(v, "txid") {
        return Outcome::Err(ProofErrorKind::TxidMismatch);
    }
    if u(m, "unlock_time") != 0 {
        return Outcome::Err(ProofErrorKind::UnlockTimeSet);
    }
    let chk = &v["monero_check_tx_proof"];
    assert!(
        chk.is_object(),
        "{}: no Monero verdict for a case decided by the proof",
        s(v, "name")
    );
    if !chk["good"].as_bool().unwrap() {
        return Outcome::Err(ProofErrorKind::InvalidProof);
    }
    let got = u(chk, "received");
    let need = u(v, "min_amount");
    if got == 0 || got < need {
        return Outcome::Err(ProofErrorKind::InsufficientAmount { got, need });
    }
    Outcome::Ok(got)
}

fn ours(v: &Value, blob: &[u8]) -> Outcome {
    let res = verify_payment(&PaymentClaim {
        txid: decode_txid(s(v, "txid")).unwrap(),
        tx_blob: blob,
        payee_address: s(v, "address"),
        message: s(v, "message"),
        proof: s(v, "proof"),
        min_amount: u(v, "min_amount"),
    });
    match res {
        Ok(p) => Outcome::Ok(p.received),
        Err(e) => Outcome::Err(e.proof_error()),
    }
}

/// R1 alone, for comparison with Monero's `check_tx_proof` (good, received).
fn ours_r1(v: &Value, blob: &[u8]) -> Option<(bool, u64)> {
    let proof = match parse_out_proof(s(v, "proof")) {
        Ok(p) => p,
        Err(VerifyError::ProofV1) => return None, // policy: V1 is never checked
        Err(e) => panic!("{}: proof does not parse: {e}", s(v, "name")),
    };
    let tx = parse_transaction(blob).ok()?;
    let address = match parse_stagenet_address(s(v, "address")) {
        Ok(a) => a,
        Err(_) => return Some((false, 0)),
    };
    Some(
        match check_out_proof(&tx, &address, s(v, "message").as_bytes(), &proof) {
            Ok(c) => (true, c.received),
            Err(VerifyError::InvalidProof) => (false, 0),
            Err(e) => panic!("{}: unexpected R1 error {e}", s(v, "name")),
        },
    )
}

#[test]
fn stagenet_vectors_match_monero() {
    let mut checked = 0;
    for (path, doc) in load() {
        let vectors = doc["vectors"].as_array().unwrap();
        let names: BTreeSet<&str> = vectors.iter().map(|v| s(v, "name")).collect();
        let refused: BTreeSet<&str> = doc["not_producible"]
            .as_array()
            .map(|a| {
                a.iter()
                    .map(|n| {
                        assert!(
                            !s(n, "wallet_rpc_error").is_empty(),
                            "not_producible needs Monero's reason"
                        );
                        s(n, "case")
                    })
                    .collect()
            })
            .unwrap_or_default();
        for r in REQUIRED {
            assert!(
                names.contains(r) || (*r == "unlock_time_set" && refused.contains(r)),
                "{}: vector {r} missing",
                path.display()
            );
            assert!(
                !(names.contains(r) && refused.contains(r)),
                "{}: {r} both present and listed as not producible",
                path.display()
            );
        }
        for v in vectors {
            let name = s(v, "name");
            let tx = &doc["txs"][s(v, "blob_of")];
            assert!(tx.is_object(), "{name}: blob_of has no tx");
            let blob = decode_hex(s(tx, "as_hex")).unwrap();

            let monero = from_monero(v, tx);
            assert_eq!(
                declared(v),
                monero,
                "{name}: generator's expect disagrees with Monero"
            );
            assert_eq!(
                ours(v, &blob),
                monero,
                "{name}: verify_payment disagrees with Monero"
            );

            let chk = &v["monero_check_tx_proof"];
            if chk.is_object() {
                if let Some(r1) = ours_r1(v, &blob) {
                    let m = (chk["good"].as_bool().unwrap(), u(chk, "received"));
                    assert_eq!(r1, m, "{name}: R1 (good, received) disagrees with Monero");
                }
            }
            checked += 1;
        }
    }
    assert!(checked >= REQUIRED.len() - 1);
}

#[test]
fn stagenet_blobs_parse_like_the_daemon_decodes_them() {
    for (path, doc) in load() {
        let txs = doc["txs"].as_object().unwrap();
        assert!(!txs.is_empty(), "{}: no txs", path.display());
        for (txid, tx) in txs {
            let m = &tx["monero"];
            assert_eq!(s(m, "tx_hash"), txid, "daemon returned another tx");
            let blob = decode_hex(s(tx, "as_hex")).unwrap();
            if m["coinbase"].as_bool().unwrap() {
                // The daemon decoded a `txin_gen` input: rejected as such, not by accident.
                assert_eq!(
                    parse_transaction(&blob).unwrap_err(),
                    VerifyError::UnsupportedTx(Unsupported::Coinbase),
                    "{txid}: coinbase"
                );
                continue;
            }
            let p = parse_transaction(&blob).unwrap_or_else(|e| panic!("{txid}: {e}"));
            assert_eq!(p.txid, decode_txid(txid).unwrap(), "{txid}: txid");
            assert_eq!(p.version, u(m, "version"), "{txid}: version");
            assert_eq!(p.unlock_time, u(m, "unlock_time"), "{txid}: unlock_time");
            assert_eq!(u64::from(p.rct_type), u(m, "rct_type"), "{txid}: rct type");
            assert_eq!(p.outputs.len() as u64, u(m, "outputs"), "{txid}: outputs");
        }
    }
}

/// R4 and R5 need canister state; the crate only compares. Here the inputs are the
/// daemon's block height and the vector's txid.
#[test]
fn r4_r5_on_stagenet_heights_and_txids() {
    for (_, doc) in load() {
        for v in doc["vectors"].as_array().unwrap() {
            if declared(v) == Outcome::Err(ProofErrorKind::TxidMismatch) {
                continue;
            }
            let Some(h) = doc["txs"][s(v, "blob_of")]["monero"]["block_height"].as_u64() else {
                continue;
            };
            assert!(check_r4_mined_after_lock(h - 1, h).is_ok());
            assert!(check_r4_mined_after_lock(h, h).is_err());
            let txid = decode_txid(s(v, "txid")).unwrap();
            let mut used = BTreeSet::new();
            assert!(check_r5_txid_unused(&txid, &used).is_ok());
            used.insert(txid);
            assert_eq!(
                check_r5_txid_unused(&txid, &used),
                Err(VerifyError::TxidReused)
            );
        }
    }
}
