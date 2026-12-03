# ProofSwap

**Peer-to-peer XMR ⇄ ckToken swaps on the Internet Computer. No bridge, no wrapped Monero, no arbitrator.**

ICP can't custody Monero. It doesn't need to. A canister holds the ck-token leg in escrow and releases it only after it has verified a Monero payment proof (`get_tx_proof`) against transaction data fetched from several independent Monero nodes via HTTPS outcalls.

```
ck-side locks tokens → xmr-side pays XMR → submits OutProof → canister verifies + waits 10 conf → release
                                         └─ no valid proof before deadline → refund + bond slashed
```

> **Status: verifier crate and outcall layer, local only.** [`crates/proofswap-xmr-verify`](./crates/proofswap-xmr-verify) agrees with Monero's own `check_tx_proof` on all 11 stagenet test vectors in [`test-vectors/`](./test-vectors) (three real payments to a primary address, a subaddress and both at once, one coinbase tx, and negative cases). One required negative case, `unlock_time != 0`, could not be generated: `monero-wallet-rpc` v0.18.5.4 refuses such transfers, so rule R3 is covered by synthetic tests only. [`canisters/backend`](./canisters/backend) is a canister skeleton with the outcall layer only: it fetches a transaction from k Monero stagenet nodes with HTTPS outcalls, reduces each answer with a transform, requires t-of-k agreement, recomputes the txid and runs the verifier. It has been run on a local replica only, never on the IC mainnet. There is no orderbook and no escrow yet. Everything else below describes the design in [`SPEC.md`](./SPEC.md), not a working system.
>
> ⚠️ **Research prototype.** Monero stagenet and ICP test tokens only. Not a service. Not audited. Don't put real funds anywhere near it.

## Why this design

| Approach | Problem |
|---|---|
| `ckXMR` (wrapped Monero) | No threshold CLSAG on ICP, and wrapping kills the privacy anyway |
| Multisig and an arbitrator (Haveno) | A human in the loop |
| Bisq XMR auto-confirm | Closest prior art: BTC leg in 2-of-2 multisig, XMR leg checked with the tx key against an explorer. But the check runs in the receiver's own client (opt-in), release depends on that client, disputes go to mediation, and it covers BTC only |
| Adaptor-signature atomic swaps (xmr-btc-swap) | Needs Bitcoin script on the other side; ICP threshold signing can't produce adaptor signatures |
| **ProofSwap** | Same idea, enforced by a contract: escrow only on the side ICP *can* control, verify the other side on-chain, release without anyone's cooperation. Works with any ICRC token |

No new cryptography: the verifier is a port of Monero's own `check_tx_proof`.

## Known weak spot

The OutProof proves *what a transaction pays*. It does not prove that the transaction is valid or mined. The canister does not check ring signatures, key images or proof of work, so inclusion and confirmations rest on agreement among t of k Monero nodes. A colluding node majority could get a forged payment accepted. See [`SPEC.md` §10](./SPEC.md#10-security-model) and open questions Q1, Q5, Q6.

Criticism of this, or of anything else in the spec, is welcome: open an issue.

## Docs

- [Overview page](https://n1c0la5-lab.github.io/proofswap/): short introduction for newcomers (source in [`site/`](./site))
- [`SPEC.md`](./SPEC.md): protocol, verification algorithm, state machine, threat model, open questions
- [`SPEC.md` §15](./SPEC.md#15-related-work): how ProofSwap compares to eigenwallet, BasicSwap, Bisq, Haveno, THORChain, Serai and DCRDEX

## Layout

```
crates/proofswap-xmr-verify/   # OutProof V2 + output scanning, no_std, builds for wasm32
crates/proofswap-outcall/      # request, transform, t-of-k agreement (no IC dependency)
canisters/backend/             # canister skeleton: outcalls + debug methods (local only);
                               #   planned: orderbook, ICRC escrow, timers
scripts/gen-test-vectors.py    # stagenet vector generator via monero-wallet-rpc
scripts/record-node-responses.py  # records raw get_transactions responses from nodes
scripts/survey-stagenet-nodes.py  # HTTPS / IPv6 / pruning survey of public stagenet nodes
scripts/e2e-local.sh           # end-to-end run on a local icp network
scripts/sabotage-m2a.sh        # re-introduces defects; the tests must turn red
test-vectors/                  # stagenet vectors with Monero's verdicts, recorded node responses
site/                          # overview page (GitHub Pages), deployed on push to main
```

Build and test (Rust 1.85+ for the crates, 1.88+ for the canister):

```
cargo test
cargo clippy --all-targets -- -D warnings
cargo build --target wasm32-unknown-unknown -p proofswap-xmr-verify -p proofswap_backend
scripts/sabotage-m2a.sh
```

Local replica ([icp-cli](https://github.com/dfinity/icp-cli) 1.2+, network on port 8020 per `icp.yaml`):

```
icp network start -d
scripts/e2e-local.sh <node-url> <node-url> <node-url>
```

The local network also accepts plain `http://` and `127.0.0.1`, so an own stagenet node works there. The IC mainnet accepts only HTTPS with a publicly valid certificate.

## License

MIT. `crates/proofswap-xmr-verify` contains code ported from Monero and is
additionally under Monero's BSD-3-Clause license, see
[`crates/proofswap-xmr-verify/LICENSE-MONERO`](./crates/proofswap-xmr-verify/LICENSE-MONERO).
