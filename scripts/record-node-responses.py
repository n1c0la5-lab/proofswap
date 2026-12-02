#!/usr/bin/env python3
"""Records real `get_transactions` responses from Monero stagenet nodes.

The bodies are stored byte for byte (as text) so the outcall transform of
`crates/proofswap-outcall` can be tested against what nodes really send
(milestone M2a). Request body, as in SPEC §6.2:

    POST /get_transactions {"txs_hashes":[<txid>],"decode_as_json":false}

Cases recorded from every node given with --node:
- the three stagenet payments of test-vectors/stagenet-2026-12-02.json
  (standard address, subaddress, both),
- the coinbase transaction of that file (the daemon returns it only as
  `pruned_as_hex`),
- a txid that does not exist.

With --pool-minutes N the script also waits up to N minutes for a transaction
to appear in the first node's pool, records it there and on every other node
while it is in the pool, then waits until it is mined and records it again.
That is the in_pool -> mined flip the transform must not hide.

Only public data is recorded: transaction blobs, heights, txids. The script is
read-only; it never sends anything but `get_transactions` and, for the pool
case, `get_transaction_pool_hashes` to the first node.

Usage:
    scripts/record-node-responses.py --out test-vectors/node-responses-<date>.json \
        --node own=http://127.0.0.1:38081 --node <label>=<url> ... [--pool-minutes 30]
"""

import argparse
import datetime
import json
import sys
import time
import urllib.error
import urllib.request

PAYMENTS = {
    "std": "558c84a622134d362174c05b4ed1becb408ee0668a34d042889f38b15a131c67",
    "sub": "a9d028feaeb75c28166f53ad9653133c78694c6c3e94b0c125170c03e376e680",
    "multi": "636b327f4cff3989536b1916b793593bd52753bee045adc8e38e51df849942c1",
    "coinbase": "3542526f2d4ed5bd1a9e59061223d00ffebbff6b2eeb7c39fb412a20281194ea",
}
# Not a real transaction: finding a tx with this hash would need a Keccak preimage.
MISSING_TXID = "00000000000000000000000000000000000000000000000000000000000000ab"


def now():
    return datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0).isoformat()


def post(url, path, payload, timeout=30):
    body = json.dumps(payload, separators=(",", ":")).encode()
    req = urllib.request.Request(
        url.rstrip("/") + path,
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()


def request_body(txid):
    return {"txs_hashes": [txid], "decode_as_json": False}


def record(label, url, case, txid):
    status, raw = post(url, "/get_transactions", request_body(txid))
    text = raw.decode("utf-8")
    print("  %-6s %-14s http %d, %d bytes" % (label, case, status, len(raw)), file=sys.stderr)
    return {
        "node": label,
        "case": case,
        "txid": txid,
        "fetched_at_utc": now(),
        "http_status": status,
        "body": text,
    }


def tx_state(body):
    d = json.loads(body)
    txs = d.get("txs") or []
    if not txs:
        return None
    return txs[0]


def pool_case(nodes, minutes, out):
    first_label, first_url = nodes[0]
    deadline = time.time() + minutes * 60
    txid = None
    print("waiting for a pool transaction on", first_label, file=sys.stderr)
    while time.time() < deadline:
        status, raw = post(first_url, "/get_transaction_pool_hashes", {})
        hashes = (json.loads(raw).get("tx_hashes") or []) if status == 200 else []
        if hashes:
            txid = hashes[0]
            break
        time.sleep(10)
    if txid is None:
        print("no pool transaction seen in %d minutes" % minutes, file=sys.stderr)
        return False
    for label, url in nodes:
        out.append(record(label, url, "in_pool", txid))
    print("waiting for", txid, "to be mined", file=sys.stderr)
    while time.time() < deadline + 30 * 60:
        t = tx_state(post(first_url, "/get_transactions", request_body(txid))[1])
        if t is not None and not t.get("in_pool"):
            for label, url in nodes:
                out.append(record(label, url, "mined_after_pool", txid))
            return True
        time.sleep(15)
    print("pool transaction not mined in time", file=sys.stderr)
    return False


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    ap.add_argument("--node", action="append", required=True, help="label=url")
    ap.add_argument("--pool-minutes", type=int, default=0)
    args = ap.parse_args()
    nodes = [tuple(n.split("=", 1)) for n in args.node]
    started = now()
    responses = []
    for label, url in nodes:
        for case, txid in PAYMENTS.items():
            responses.append(record(label, url, case, txid))
        responses.append(record(label, url, "missing", MISSING_TXID))
    pool_ok = None
    if args.pool_minutes:
        pool_ok = pool_case(nodes, args.pool_minutes, responses)
    doc = {
        "generator": "scripts/record-node-responses.py",
        "network": "stagenet",
        "recorded_at_utc": started,
        "request": {"method": "POST", "path": "/get_transactions", "body": "see note"},
        "note": (
            "Bodies are the nodes' raw responses to POST /get_transactions with "
            '{"txs_hashes":[txid],"decode_as_json":false}, stored as text, byte for byte.'
        ),
        "nodes": {label: url for label, url in nodes},
        "pool_case_recorded": pool_ok,
        "responses": responses,
    }
    with open(args.out, "w") as f:
        json.dump(doc, f, indent=1)
        f.write("\n")
    print("wrote", len(responses), "responses to", args.out, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
