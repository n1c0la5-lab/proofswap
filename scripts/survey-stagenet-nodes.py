#!/usr/bin/env python3
"""Survey public Monero stagenet nodes for use as outcall targets (SPEC Q6).

Read-only and deliberately small: per node at most four `get_transactions`
requests for one known stagenet txid (HTTPS and HTTP, each over IPv4 and IPv6)
plus one request with four old txids to see whether the node is pruned.

For every node it reports:
- DNS: A and AAAA records,
- for each of https/http x IPv4/IPv6: whether a connection works, the HTTP
  status, whether `get_transactions` answers without login and returns the full
  blob (`as_hex`) and the block height, and the round trip in ms,
- pruned: how many of four old transactions come back without `as_hex`.

HTTPS uses the system CA store with hostname verification, like an ICP HTTPS
outcall needs a publicly valid certificate. A working IPv6 HTTPS path matters
because ICP replicas connect over IPv6 first and fall back to a SOCKS proxy only
when that fails.

This script does not choose nodes. Usage:

    scripts/survey-stagenet-nodes.py [--out survey.json] [host:port ...]
"""

import argparse
import datetime
import http.client
import json
import socket
import ssl
import sys
import time

# Candidates as listed by public node lists (Feather wallet's nodes.json,
# xmr.ditatompel.com stagenet list) at the time of writing. Listing a node here
# is not an endorsement.
CANDIDATES = [
    "node.monerodevs.org:38089",
    "node2.monerodevs.org:38089",
    "stagenet.xmr-tw.org:38081",
    "stagenet.xmr.kernal.eu:38089",
    "xmr-lux.boldsuck.org:38081",
    "node.sethforprivacy.com:38089",
    "stagenet.community.rino.io:38081",
]

# A mined stagenet payment from test-vectors/stagenet-2026-12-02.json (std_ok).
PROBE_TXID = "558c84a622134d362174c05b4ed1becb408ee0668a34d042889f38b15a131c67"
# Old non-coinbase stagenet transactions (heights 1800000, 2000001, 2150000,
# 2200000). A pruned node keeps the prunable part of only about 1/8 of old
# transactions and returns the rest without `as_hex`.
OLD_TXIDS = [
    "5bdb01890c44e5d2894766921c92d5fe3a34c5f1b287ec64695b11b8b19e91ad",
    "d04c94e03eb660dbbe022c1fe1f97b903f44a310639bb82ecb8dbac77604a188",
    "c0dcbc2a29fe6bb6d242e30d44b80b8472fb877a05cdaf17bb132e63a27d0627",
    "62c91d1e2c3c54f3eb152675f73fde17b454c363f048670a5c835ed89bff1b66",
]
TIMEOUT = 10


def resolve(host, port, family):
    try:
        infos = socket.getaddrinfo(host, port, family, socket.SOCK_STREAM)
    except socket.gaierror:
        return []
    out = []
    for info in infos:
        ip = info[4][0]
        if ip not in out:
            out.append(ip)
    return out


class PinnedConnection(http.client.HTTPConnection):
    """HTTP(S) connection to one fixed IP, with Host header and SNI for `host`."""

    def __init__(self, host, port, ip, family, tls):
        super().__init__(host, port, timeout=TIMEOUT)
        self._ip = ip
        self._family = family
        self._tls = tls

    def connect(self):
        sock = socket.socket(self._family, socket.SOCK_STREAM)
        sock.settimeout(TIMEOUT)
        sock.connect((self._ip, self.port))
        if self._tls:
            ctx = ssl.create_default_context()
            sock = ctx.wrap_socket(sock, server_hostname=self.host)
        self.sock = sock


def post(host, port, ip, family, tls, txids):
    body = json.dumps({"txs_hashes": txids, "decode_as_json": False}).encode()
    conn = PinnedConnection(host, port, ip, family, tls)
    t0 = time.monotonic()
    try:
        conn.request(
            "POST",
            "/get_transactions",
            body=body,
            headers={"Content-Type": "application/json"},
        )
        resp = conn.getresponse()
        data = resp.read()
        ms = round((time.monotonic() - t0) * 1000)
        return {"status": resp.status, "ms": ms, "bytes": len(data), "body": data}
    except ssl.SSLCertVerificationError as e:
        return {"error": "tls-cert: " + (e.verify_message or str(e))}
    except ssl.SSLError as e:
        return {"error": "tls: " + e.__class__.__name__ + " " + str(e.reason)}
    except (socket.timeout, TimeoutError):
        return {"error": "timeout"}
    except ConnectionRefusedError:
        return {"error": "refused"}
    except OSError as e:
        return {"error": "os: " + (e.strerror or str(e))}
    except http.client.HTTPException as e:
        return {"error": "http: " + e.__class__.__name__}
    finally:
        conn.close()


def classify_probe(r):
    """Reduces a probe response to the facts the canister needs."""
    if "error" in r:
        return {"ok": False, "error": r["error"]}
    out = {"ok": False, "http": r["status"], "ms": r["ms"], "bytes": r["bytes"]}
    if r["status"] == 401:
        out["error"] = "login required"
        return out
    if r["status"] != 200:
        out["error"] = "http %d" % r["status"]
        return out
    try:
        d = json.loads(r["body"])
    except ValueError:
        out["error"] = "not json"
        return out
    txs = d.get("txs") or []
    if d.get("status") != "OK" or len(txs) != 1:
        out["error"] = "rpc status %r, %d txs" % (d.get("status"), len(txs))
        return out
    t = txs[0]
    out["ok"] = True
    out["full_blob"] = bool(t.get("as_hex"))
    out["block_height"] = t.get("block_height")
    out["in_pool"] = t.get("in_pool")
    return out


def pruned_check(host, port, ip, family, tls):
    r = post(host, port, ip, family, tls, OLD_TXIDS)
    if "error" in r or r["status"] != 200:
        return {"error": r.get("error") or "http %d" % r["status"]}
    try:
        d = json.loads(r["body"])
    except ValueError:
        return {"error": "not json"}
    txs = d.get("txs") or []
    without = sum(1 for t in txs if not t.get("as_hex"))
    return {"asked": len(OLD_TXIDS), "returned": len(txs), "without_as_hex": without}


def survey(node):
    host, port = node.rsplit(":", 1)
    port = int(port)
    a = resolve(host, port, socket.AF_INET)
    aaaa = resolve(host, port, socket.AF_INET6)
    res = {"node": node, "A": a, "AAAA": aaaa, "paths": {}}
    working = None
    for scheme, tls in (("https", True), ("http", False)):
        for fam_name, family, addrs in (
            ("ipv4", socket.AF_INET, a),
            ("ipv6", socket.AF_INET6, aaaa),
        ):
            key = scheme + "/" + fam_name
            if not addrs:
                res["paths"][key] = {"ok": False, "error": "no DNS record"}
                continue
            c = classify_probe(post(host, port, addrs[0], family, tls, [PROBE_TXID]))
            res["paths"][key] = c
            if c["ok"] and working is None:
                working = (addrs[0], family, tls)
    if working:
        res["pruned_check"] = pruned_check(host, port, *working)
    return res


def cell(p):
    if p["ok"]:
        blob = "blob" if p["full_blob"] else "NO as_hex"
        return "yes, %d ms, %s" % (p["ms"], blob)
    return "no (%s)" % p["error"]


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--out")
    ap.add_argument("nodes", nargs="*")
    args = ap.parse_args()
    nodes = args.nodes or CANDIDATES
    started = datetime.datetime.now(datetime.timezone.utc).replace(microsecond=0)
    results = [survey(n) for n in nodes]
    doc = {
        "measured_at_utc": started.isoformat(),
        "probe_txid": PROBE_TXID,
        "old_txids": OLD_TXIDS,
        "results": results,
    }
    if args.out:
        with open(args.out, "w") as f:
            json.dump(doc, f, indent=1)
    print("measured at", doc["measured_at_utc"])
    print("| node | A | AAAA | https/ipv4 | https/ipv6 | http/ipv4 | http/ipv6 | old txs without as_hex |")
    print("|---|---|---|---|---|---|---|---|")
    for r in results:
        pc = r.get("pruned_check")
        if pc is None:
            pruned = "-"
        elif "error" in pc:
            pruned = pc["error"]
        else:
            pruned = "%d of %d" % (pc["without_as_hex"], pc["returned"])
        print(
            "| %s | %d | %d | %s | %s | %s | %s | %s |"
            % (
                r["node"],
                len(r["A"]),
                len(r["AAAA"]),
                cell(r["paths"]["https/ipv4"]),
                cell(r["paths"]["https/ipv6"]),
                cell(r["paths"]["http/ipv4"]),
                cell(r["paths"]["http/ipv6"]),
                pruned,
            )
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
