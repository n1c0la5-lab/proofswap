//! The request sent to each node (SPEC §6.2).

use crate::encode_hex;

/// Daemon RPC path. Plain JSON endpoint, allowed on restricted RPC.
pub const GET_TRANSACTIONS_PATH: &str = "/get_transactions";

/// `<node>/get_transactions`. `node` is a base URL such as
/// `https://node.example:38089`; a trailing `/` is dropped.
pub fn request_url(node: &str) -> String {
    let mut url = node.trim_end_matches('/').to_owned();
    url.push_str(GET_TRANSACTIONS_PATH);
    url
}

/// `{"txs_hashes":["<txid>"],"decode_as_json":false}`.
///
/// The txid is always lowercase hex, so every replica sends identical bytes.
pub fn request_body(txid: &[u8; 32]) -> Vec<u8> {
    format!(
        "{{\"txs_hashes\":[\"{}\"],\"decode_as_json\":false}}",
        encode_hex(txid)
    )
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn body_is_the_spec_body() {
        let txid = [0xabu8; 32];
        let body = String::from_utf8(request_body(&txid)).unwrap();
        assert_eq!(
            body,
            format!(
                "{{\"txs_hashes\":[\"{}\"],\"decode_as_json\":false}}",
                "ab".repeat(32)
            )
        );
        let v: serde_json::Value = serde_json::from_str(&body).unwrap();
        assert_eq!(v["decode_as_json"], false);
    }

    #[test]
    fn url_joins_once() {
        assert_eq!(
            request_url("https://n.example:38089/"),
            "https://n.example:38089/get_transactions"
        );
        assert_eq!(
            request_url("http://127.0.0.1:38081"),
            "http://127.0.0.1:38081/get_transactions"
        );
    }
}
