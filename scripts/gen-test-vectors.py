#!/usr/bin/env python3
"""Generate stagenet test vectors for proofswap-xmr-verify (milestone M1b).

Every verdict in the output comes from Monero itself, never from this repository's
code: `check_tx_proof` of `monero-wallet-rpc` for the proof, and the daemon's own
transaction decoding (`get_transactions` with `decode_as_json`) for the txid of a
blob, `unlock_time`, the RingCT type and the block height. The Rust test
`crates/proofswap-xmr-verify/tests/stagenet_vectors.rs` compares the crate's result
against these verdicts, which is what makes the vectors non-circular.

Phases (state is kept in a JSON file outside the repo, so an interrupted run resumes
without spending coins twice):
  1. split    payer sends small amounts to four of its own subaddresses, so that the
              four payments below can each spend their own input (a fresh output is
              locked for 10 blocks; one big input would force a wait between payments).
  2. wait     until the split outputs are unlocked (bounded wait).
  3. pay      four transfers, each from one payer subaddress:
                std     -> payee primary address
                sub     -> payee subaddress (single destination: R = r*D, no
                           additional tx keys)
                multi   -> payee subaddress + payee primary (additional tx keys)
                unlock  -> payee primary with unlock_time != 0 (negative R3).
                           monero-wallet-rpc v0.18.5.4 refuses this transfer
                           ("Transaction cannot have non-zero unlock time"); the
                           refusal is recorded under `not_producible` in the
                           output and the case is skipped, not worked around.
  4. wait     until every payment has N_CONF confirmations (bounded wait).
  5. collect  blobs from the daemon, proofs from the payer wallet (`get_tx_proof`),
              Monero's verdicts, one coinbase tx as a pre-CLSAG/BP+ negative (R6),
              and write test-vectors/stagenet-<UTC date>.json.

Negative cases: wrong message, wrong address, OutProofV1 header, amount below the
requirement, subaddress keys checked as a standard address, unlock_time != 0, txid
not matching the blob, coinbase transaction.

Secrets: the wallet-rpc digest login is read from ~/monero/wallets/.rpc-login
("user:password") and the wallet password from ~/monero/wallets/.wallet-pass. Their
contents are never printed, logged or written to the output file. The output file
contains only public chain data, public addresses, messages and proofs. A check at
the end refuses to write the file if either secret occurs in it.

Usage:
  python3 scripts/gen-test-vectors.py              # plan only, no RPC call
  python3 scripts/gen-test-vectors.py --execute    # spends stagenet coins
"""

import argparse
import datetime
import hashlib
import http.client
import json
import os
import secrets
import sys
import time
import urllib.request

DAEMON = "http://127.0.0.1:38081"
WALLET_HOST, WALLET_PORT = "127.0.0.1", 38083
WALLET_RPC = f"http://{WALLET_HOST}:{WALLET_PORT}/json_rpc"
WALLET_DIR = os.path.expanduser("~/monero/wallets")
RPC_LOGIN_FILE = os.path.join(WALLET_DIR, ".rpc-login")
WALLET_PASS_FILE = os.path.join(WALLET_DIR, ".wallet-pass")
DEFAULT_STATE = os.path.expanduser("~/monero/proofswap-gen-state.json")
REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
OUT_DIR = os.path.join(REPO, "test-vectors")

# Message format from SPEC 6.1. The canister id is a fixed placeholder principal;
# the verifier only needs a well-formed one.
CANISTER_ID = "ryjl3-tyaaa-aaaaa-aaaba-cai"
PICO = 10**12
MILLI = PICO // 1000  # 0.001 sXMR

# Payments (piconero). Kept small: stagenet coins are scarce.
AMOUNTS = {
    "std": 10 * MILLI,
    "sub": 5 * MILLI,
    "multi_sub": 2 * MILLI,
    "multi_std": 2 * MILLI + MILLI // 2,
    "unlock": 1 * MILLI,
}
# What each payer subaddress receives in the split, payment + fee margin.
SPLIT = {
    "std": 12 * MILLI,
    "sub": 7 * MILLI,
    "multi": 6 * MILLI,
    "unlock": 2 * MILLI,
}
N_CONF = 10  # SPEC 3: default and minimum N_conf
UNLOCK_DELTA = 30  # unlock_time = current height + this (blocks), negative R3 only
POLL_SECS = 60
MAX_WAIT_SPLIT_MIN = 60
MAX_WAIT_CONF_MIN = 90

STAGENET_STD_PREFIX = 24


def message(order_id):
    return f"proofswap:v1:{CANISTER_ID}:{order_id}"


def read_secret(path):
    with open(path, "r", encoding="utf-8") as f:
        return f.read().strip()


def log(msg):
    print(f"[{datetime.datetime.now(datetime.timezone.utc):%H:%M:%S}Z] {msg}", flush=True)


# ---------------------------------------------------------------- Keccak, Base58
# Needed only to re-encode a subaddress's keys with the standard-address prefix
# (negative case "sub_as_standard"). Checked at run time against addresses that
# monero-wallet-rpc itself produced, before it is used.

_RC = [
    0x0000000000000001, 0x0000000000008082, 0x800000000000808A, 0x8000000080008000,
    0x000000000000808B, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
    0x000000000000008A, 0x0000000000000088, 0x0000000080008009, 0x000000008000000A,
    0x000000008000808B, 0x800000000000008B, 0x8000000000008089, 0x8000000000008003,
    0x8000000000008002, 0x8000000000000080, 0x000000000000800A, 0x800000008000000A,
    0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
]
_ROT = [
    [0, 36, 3, 41, 18], [1, 44, 10, 45, 2], [62, 6, 43, 15, 61],
    [28, 55, 25, 21, 56], [27, 20, 39, 8, 14],
]
_M64 = (1 << 64) - 1


def _rol(v, n):
    return ((v << n) | (v >> (64 - n))) & _M64 if n else v


def _keccak_f(a):
    for rc in _RC:
        c = [a[x][0] ^ a[x][1] ^ a[x][2] ^ a[x][3] ^ a[x][4] for x in range(5)]
        d = [c[(x - 1) % 5] ^ _rol(c[(x + 1) % 5], 1) for x in range(5)]
        a = [[a[x][y] ^ d[x] for y in range(5)] for x in range(5)]
        b = [[0] * 5 for _ in range(5)]
        for x in range(5):
            for y in range(5):
                b[y][(2 * x + 3 * y) % 5] = _rol(a[x][y], _ROT[x][y])
        a = [[b[x][y] ^ ((~b[(x + 1) % 5][y]) & b[(x + 2) % 5][y]) for y in range(5)] for x in range(5)]
        a[0][0] ^= rc
    return a


def keccak256(data):
    """Original Keccak-256 (pad 0x01), as Monero's cn_fast_hash; not SHA3-256."""
    rate = 136
    msg = bytearray(data)
    msg.append(0x01)
    while len(msg) % rate:
        msg.append(0)
    msg[-1] |= 0x80
    a = [[0] * 5 for _ in range(5)]
    for off in range(0, len(msg), rate):
        block = msg[off:off + rate]
        for i in range(rate // 8):
            x, y = i % 5, i // 5
            a[x][y] ^= int.from_bytes(block[8 * i:8 * i + 8], "little")
        a = _keccak_f(a)
    out = b"".join(a[i % 5][i // 5].to_bytes(8, "little") for i in range(4))
    return out


_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_ENC_SIZES = [0, 2, 3, 5, 6, 7, 9, 10, 11]


def _b58_enc_block(block):
    n = int.from_bytes(block, "big")
    size = _ENC_SIZES[len(block)]
    out = []
    for _ in range(size):
        n, r = divmod(n, 58)
        out.append(_B58[r])
    return "".join(reversed(out))


def _b58_dec_block(s):
    n = 0
    for ch in s:
        n = n * 58 + _B58.index(ch)
    size = _ENC_SIZES.index(len(s))
    return n.to_bytes(size, "big")


def b58_encode(data):
    return "".join(_b58_enc_block(data[i:i + 8]) for i in range(0, len(data), 8))


def b58_decode(s):
    return b"".join(_b58_dec_block(s[i:i + 11]) for i in range(0, len(s), 11))


def _varint(v):
    out = bytearray()
    while v >= 0x80:
        out.append((v & 0x7F) | 0x80)
        v >>= 7
    out.append(v)
    return bytes(out)


def address_keys(addr):
    raw = b58_decode(addr)
    body, check = raw[:-4], raw[-4:]
    if keccak256(body)[:4] != check:
        raise ValueError("address checksum mismatch")
    # prefix varint (one or two bytes for Monero's prefixes), then 64 bytes of keys
    return body[:-64], body[-64:]


def encode_address(prefix, keys):
    body = _varint(prefix) + keys
    return b58_encode(body + keccak256(body)[:4])


def self_check_encoding(known_addresses):
    """Our Keccak/Base58 must reproduce addresses that Monero produced."""
    for addr in known_addresses:
        prefix_bytes, keys = address_keys(addr)
        pos, prefix, shift = 0, 0, 0
        while True:
            b = prefix_bytes[pos]
            prefix |= (b & 0x7F) << shift
            pos += 1
            shift += 7
            if b < 0x80:
                break
        if encode_address(prefix, keys) != addr:
            sys.exit("ABORT: local Base58/Keccak does not reproduce a Monero address")


# ---------------------------------------------------------------- RPC


class WalletRpc:
    """JSON-RPC client with HTTP digest auth (MD5, qop=auth).

    urllib's digest handler fails against monero-wallet-rpc (two challenges, MD5 and
    MD5-sess), so the response is computed here.
    """

    def __init__(self):
        self.user, _, self.password = read_secret(RPC_LOGIN_FILE).partition(":")
        self.nc = 0

    def _auth(self, challenge):
        fields = {}
        for part in challenge[len("Digest "):].split(","):
            k, _, v = part.strip().partition("=")
            fields[k] = v.strip('"')
        realm, nonce = fields["realm"], fields["nonce"]
        self.nc += 1
        nc = f"{self.nc:08x}"
        cnonce = secrets.token_hex(8)
        md5 = lambda s: hashlib.md5(s.encode()).hexdigest()  # noqa: E731
        ha1 = md5(f"{self.user}:{realm}:{self.password}")
        ha2 = md5("POST:/json_rpc")
        resp = md5(f"{ha1}:{nonce}:{nc}:{cnonce}:auth:{ha2}")
        return (
            f'Digest username="{self.user}", realm="{realm}", nonce="{nonce}", '
            f'uri="/json_rpc", algorithm=MD5, qop=auth, nc={nc}, cnonce="{cnonce}", '
            f'response="{resp}"'
        )

    def call(self, method, params=None, timeout=900):
        # The digest nonce is bound to the TCP connection, so the challenge and the
        # authenticated retry must use the same connection.
        body = json.dumps({"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}}).encode()
        headers = {"Content-Type": "application/json"}
        conn = http.client.HTTPConnection(WALLET_HOST, WALLET_PORT, timeout=timeout)
        try:
            conn.request("POST", "/json_rpc", body=body, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            if resp.status == 401:
                challenges = [c for c in resp.headers.get_all("WWW-authenticate") or []
                              if "algorithm=MD5," in c + ","]
                if not challenges:
                    raise RuntimeError("wallet-rpc: no MD5 digest challenge")
                headers["Authorization"] = self._auth(challenges[0])
                conn.request("POST", "/json_rpc", body=body, headers=headers)
                resp = conn.getresponse()
                raw = resp.read()
            if resp.status != 200:
                raise RuntimeError(f"wallet-rpc {method}: HTTP {resp.status}")
        finally:
            conn.close()
        out = json.loads(raw)
        if "error" in out:
            # error messages from wallet-rpc do not contain the password
            raise RuntimeError(f"wallet-rpc {method}: {out['error'].get('message')}")
        return out["result"]

    def open(self, name):
        self.call("open_wallet", {"filename": name, "password": read_secret(WALLET_PASS_FILE)})
        self.call("refresh")


def daemon(path, payload=None, timeout=120):
    data = json.dumps(payload).encode() if payload is not None else None
    req = urllib.request.Request(DAEMON + path, data=data, headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.load(resp)


def daemon_json_rpc(method, params=None):
    out = daemon("/json_rpc", {"jsonrpc": "2.0", "id": "0", "method": method, "params": params or {}})
    if "error" in out:
        raise RuntimeError(f"daemon {method}: {out['error'].get('message')}")
    return out["result"]


def preflight():
    info = daemon("/get_info")
    if not info.get("stagenet") or info.get("mainnet") or info.get("testnet") or info.get("nettype") != "stagenet":
        sys.exit("ABORT: daemon is not a stagenet node")
    if not info.get("synchronized"):
        sys.exit(f"ABORT: daemon not synchronized ({info.get('height')}/{info.get('target_height')})")
    return info


def chain_height():
    return daemon("/get_info")["height"]


def daemon_tx(txid):
    """Monero's view of a tx: blob plus the daemon's own decoding of it."""
    res = daemon("/get_transactions", {"txs_hashes": [txid], "decode_as_json": True})
    txs = res.get("txs") or []
    if len(txs) != 1:
        raise RuntimeError(f"tx {txid} not returned by the daemon")
    t = txs[0]
    blob, field = t.get("as_hex"), "as_hex"
    if not blob and t.get("pruned_as_hex") and not t.get("prunable_as_hex"):
        # monerod v0.18.5.4 returns a coinbase tx (RingCT type 0, empty prunable
        # part) only as pruned_as_hex, with as_hex empty.
        blob, field = t["pruned_as_hex"], "pruned_as_hex"
    if not blob:
        raise RuntimeError(f"tx {txid}: no blob from the daemon (pruned node?)")
    dec = json.loads(t["as_json"])
    rct = dec.get("rct_signatures") or {}
    return {
        "as_hex": blob,
        "monero": {
            "blob_field": field,
            "tx_hash": t["tx_hash"],
            "block_height": t.get("block_height"),
            "in_pool": t.get("in_pool"),
            "version": dec.get("version"),
            "unlock_time": dec.get("unlock_time"),
            "rct_type": rct.get("type"),
            "coinbase": any("gen" in vin for vin in dec.get("vin", [])),
            "outputs": len(dec.get("vout", [])),
        },
    }


def confirmations(txid):
    res = daemon("/get_transactions", {"txs_hashes": [txid], "decode_as_json": False})
    txs = res.get("txs") or []
    if len(txs) != 1 or txs[0].get("in_pool") or not txs[0].get("block_height"):
        return 0
    return chain_height() - txs[0]["block_height"]


def wait_until(what, pred, max_minutes):
    deadline = time.monotonic() + max_minutes * 60
    while True:
        ok, detail = pred()
        log(f"wait {what}: {detail}")
        if ok:
            return
        if time.monotonic() > deadline:
            sys.exit(f"ABORT: {what} not reached within {max_minutes} min; state kept, re-run to resume")
        time.sleep(POLL_SECS)


# ---------------------------------------------------------------- state


def load_state(path):
    if os.path.exists(path):
        with open(path, "r", encoding="utf-8") as f:
            return json.load(f)
    return {}


def save_state(path, state):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)
    os.replace(tmp, path)


# ---------------------------------------------------------------- phases


def transfer(w, dests, subaddr_index=None, unlock_time=0):
    params = {
        "destinations": [{"address": a, "amount": amt} for a, amt in dests],
        "account_index": 0,
        "priority": 0,
        "unlock_time": unlock_time,
        "get_tx_key": False,
    }
    if subaddr_index is not None:
        params["subaddr_indices"] = [subaddr_index]
    res = w.call("transfer", params)
    log(f"sent {res['tx_hash']} amount {res['amount']} fee {res['fee']}")
    return {"txid": res["tx_hash"], "amount": res["amount"], "fee": res["fee"]}


def phase_split(w, st, path):
    if "split" in st:
        return
    w.open("payee")
    st["payee_std"] = w.call("get_address", {"account_index": 0})["address"]
    st["payee_sub"] = w.call("create_address", {"account_index": 0, "label": "proofswap-vectors"})["address"]
    w.call("close_wallet")

    w.open("payer")
    st["payer_std"] = w.call("get_address", {"account_index": 0})["address"]
    bal = w.call("get_balance", {"account_index": 0})
    need = sum(SPLIT.values()) + MILLI
    log(f"payer unlocked {bal['unlocked_balance']}, need {need}")
    if bal["unlocked_balance"] < need:
        sys.exit(f"ABORT: payer unlocked balance {bal['unlocked_balance']} < {need} piconero")
    subs = {}
    for k in SPLIT:
        r = w.call("create_address", {"account_index": 0, "label": f"proofswap-split-{k}"})
        subs[k] = {"index": r["address_index"], "address": r["address"]}
    st["payer_subs"] = {k: v["index"] for k, v in subs.items()}
    save_state(path, st)
    st["split"] = transfer(w, [(subs[k]["address"], SPLIT[k]) for k in SPLIT])
    save_state(path, st)
    w.call("close_wallet")


def payments_done(st):
    return set(st.get("pay", {})) | set(st.get("refused", {}))


def phase_wait_split(w, st):
    if len(payments_done(st)) == 4:
        return
    w.open("payer")

    def pred():
        w.call("refresh")
        per = {e["address_index"]: e for e in w.call("get_balance", {"account_index": 0})["per_subaddress"]}
        todo = {k: i for k, i in st["payer_subs"].items() if k not in payments_done(st)}
        ready = all(per.get(i, {}).get("unlocked_balance", 0) >= SPLIT[k] for k, i in todo.items())
        return ready, f"split conf {confirmations(st['split']['txid'])}, unlocked={ready}"

    wait_until("split outputs unlocked", pred, MAX_WAIT_SPLIT_MIN)
    w.call("close_wallet")


def phase_pay(w, st, path):
    st.setdefault("pay", {})
    if len(payments_done(st)) == 4:
        return
    w.open("payer")
    subs = st["payer_subs"]
    std, sub = st["payee_std"], st["payee_sub"]
    plan = [
        ("std", [(std, AMOUNTS["std"])], 0),
        ("sub", [(sub, AMOUNTS["sub"])], 0),
        ("multi", [(sub, AMOUNTS["multi_sub"]), (std, AMOUNTS["multi_std"])], 0),
        ("unlock", [(std, AMOUNTS["unlock"])], None),
    ]
    for name, dests, unlock in plan:
        if name in payments_done(st):
            continue
        if unlock is None:
            unlock = chain_height() + UNLOCK_DELTA
            st["unlock_time_requested"] = unlock
            try:
                st["pay"][name] = transfer(w, dests, subaddr_index=subs[name], unlock_time=unlock)
            except RuntimeError as e:
                # monero-wallet-rpc v0.18.5.4 refuses this ("Transaction cannot have
                # non-zero unlock time"). Recorded, not worked around.
                log(f"refused by wallet-rpc: {name}: {e}")
                st.setdefault("refused", {})[name] = str(e)
        else:
            st["pay"][name] = transfer(w, dests, subaddr_index=subs[name], unlock_time=unlock)
        save_state(path, st)
    w.call("close_wallet")


def phase_wait_conf(st):
    def pred():
        c = {k: confirmations(v["txid"]) for k, v in st["pay"].items()}
        return all(n >= N_CONF for n in c.values()), f"confirmations {c}"

    wait_until(f"{N_CONF} confirmations", pred, MAX_WAIT_CONF_MIN)


def oracle(w, txid, address, msg, sig):
    """Monero's verdict on (txid, address, message, signature)."""
    try:
        chk = w.call("check_tx_proof", {"txid": txid, "address": address, "message": msg, "signature": sig})
        return {"good": bool(chk["good"]), "received": chk.get("received", 0)}
    except RuntimeError as e:
        return {"good": False, "received": 0, "error": str(e)}


def validate(w, address):
    r = w.call("validate_address", {"address": address, "any_net_type": True})
    return {"valid": r.get("valid"), "subaddress": r.get("subaddress"), "nettype": r.get("nettype"),
            "integrated": r.get("integrated")}


def phase_collect(w, st, info):
    pay = st["pay"]
    std_addr, sub_addr, payer_addr = st["payee_std"], st["payee_sub"], st["payer_std"]
    self_check_encoding([std_addr, sub_addr, payer_addr])
    _, sub_keys = address_keys(sub_addr)
    sub_as_std = encode_address(STAGENET_STD_PREFIX, sub_keys)

    txs = {}
    for k in pay:
        txs[pay[k]["txid"]] = daemon_tx(pay[k]["txid"])
    # One coinbase tx from a recent, well-confirmed block (negative R6).
    hdr = daemon_json_rpc("get_block_header_by_height", {"height": chain_height() - 20})["block_header"]
    cb_txid = hdr["miner_tx_hash"]
    txs[cb_txid] = daemon_tx(cb_txid)

    w.open("payer")
    m1, m2 = message(1), message(2)
    out = []

    def add(name, rule, txid, blob_of, address, msg, proof, min_amount, expect, check):
        out.append({
            "name": name,
            "rule": rule,
            "txid": txid,
            "blob_of": blob_of,
            "address": address,
            "message": msg,
            "proof": proof,
            "min_amount": min_amount,
            "expect": expect,
            "monero_check_tx_proof": check,
        })

    def prove(txid, address, msg):
        return w.call("get_tx_proof", {"txid": txid, "address": address, "message": msg})["signature"]

    t = pay["std"]["txid"]
    sig = prove(t, std_addr, m1)
    ok = oracle(w, t, std_addr, m1, sig)
    add("std_ok", "ok", t, t, std_addr, m1, sig, AMOUNTS["std"], {"ok": AMOUNTS["std"]}, ok)
    add("std_wrong_message", "R1", t, t, std_addr, m2, sig, 1, {"error": "InvalidProof"},
        oracle(w, t, std_addr, m2, sig))
    add("std_wrong_address", "R1", t, t, payer_addr, m1, sig, 1, {"error": "InvalidProof"},
        oracle(w, t, payer_addr, m1, sig))
    v1 = "OutProofV1" + sig[len("OutProofV2"):]
    add("std_v1_header", "R1", t, t, std_addr, m1, v1, 1, {"error": "InvalidProof"},
        oracle(w, t, std_addr, m1, v1))
    add("std_insufficient", "R2", t, t, std_addr, m1, sig, AMOUNTS["std"] + 1,
        {"error": "InsufficientAmount", "got": AMOUNTS["std"], "need": AMOUNTS["std"] + 1}, ok)
    add("std_txid_mismatch", "txid", pay["sub"]["txid"], t, std_addr, m1, sig, 1,
        {"error": "TxidMismatch"}, None)

    t = pay["sub"]["txid"]
    sig = prove(t, sub_addr, m1)
    add("sub_ok", "ok", t, t, sub_addr, m1, sig, AMOUNTS["sub"], {"ok": AMOUNTS["sub"]},
        oracle(w, t, sub_addr, m1, sig))
    add("sub_as_standard", "R1", t, t, sub_as_std, m1, sig, 1, {"error": "InvalidProof"},
        oracle(w, t, sub_as_std, m1, sig))

    t = pay["multi"]["txid"]
    sig = prove(t, sub_addr, m1)
    add("multi_sub_ok", "ok", t, t, sub_addr, m1, sig, AMOUNTS["multi_sub"], {"ok": AMOUNTS["multi_sub"]},
        oracle(w, t, sub_addr, m1, sig))
    sig = prove(t, std_addr, m1)
    add("multi_std_ok", "ok", t, t, std_addr, m1, sig, AMOUNTS["multi_std"], {"ok": AMOUNTS["multi_std"]},
        oracle(w, t, std_addr, m1, sig))

    if "unlock" in pay:
        t = pay["unlock"]["txid"]
        sig = prove(t, std_addr, m1)
        add("unlock_time_set", "R3", t, t, std_addr, m1, sig, 1, {"error": "UnlockTimeSet"},
            oracle(w, t, std_addr, m1, sig))

    sig = prove(pay["std"]["txid"], std_addr, m1)
    add("coinbase_unsupported", "R6", cb_txid, cb_txid, std_addr, m1, sig, 1, {"error": "UnsupportedTx"}, None)

    addresses = {a: validate(w, a) for a in (std_addr, sub_addr, payer_addr, sub_as_std)}
    version = w.call("get_version")
    w.call("close_wallet")

    return {
        "generator": "scripts/gen-test-vectors.py",
        "network": "stagenet",
        "monero_release": "v0.18.5.4",
        "wallet_rpc_version": version.get("version"),
        "daemon_height": chain_height(),
        "n_conf_waited": N_CONF,
        "canister_id": CANISTER_ID,
        "note": "Verdicts under monero_check_tx_proof come from monero-wallet-rpc check_tx_proof; "
                "fields under txs.*.monero from the daemon's decode_as_json. 'expect' is the "
                "result proofswap-xmr-verify must give under SPEC 6.3 / 8.",
        "monero_validate_address": addresses,
        "not_producible": [
            {"case": "unlock_time_set", "rule": "R3", "wallet_rpc_error": st["refused"][k]}
            for k in st.get("refused", {}) if k == "unlock"
        ],
        "txs": txs,
        "vectors": out,
    }


def write_output(doc):
    text = json.dumps(doc, indent=2) + "\n"
    # The secrets are the two passwords (and the login line as a whole). The RPC
    # user name is not secret and may equal a word of the public proof message.
    login = read_secret(RPC_LOGIN_FILE)
    secrets_ = [login, login.partition(":")[2], read_secret(WALLET_PASS_FILE)]
    if any(x and x in text for x in secrets_):
        sys.exit("ABORT: a secret value occurs in the output; nothing written")
    os.makedirs(OUT_DIR, exist_ok=True)
    path = os.path.join(OUT_DIR, f"stagenet-{datetime.datetime.now(datetime.timezone.utc):%Y-%m-%d}.json")
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    log(f"WROTE {len(doc['vectors'])} vectors, {len(doc['txs'])} txs to {path}")


def run(state_path):
    info = preflight()
    w = WalletRpc()
    st = load_state(state_path)
    phase_split(w, st, state_path)
    phase_wait_split(w, st)
    phase_pay(w, st, state_path)
    phase_wait_conf(st)
    write_output(phase_collect(w, st, info))


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--execute", action="store_true", help="really call the RPCs and spend stagenet coins")
    ap.add_argument("--state", default=DEFAULT_STATE, help="resume file (txids, addresses; no secrets)")
    args = ap.parse_args()
    if not args.execute:
        total = sum(AMOUNTS.values())
        print("PLAN ONLY (no RPC call). Would:")
        print(f"  check {DAEMON}/get_info is stagenet + synchronized")
        print(f"  use wallet-rpc {WALLET_RPC} with wallets payer, payee in {WALLET_DIR}")
        print(f"  split {sum(SPLIT.values())} piconero to 4 payer subaddresses (1 tx)")
        print(f"  send 4 payments to payee, total {total} piconero + fees")
        print(f"  wait for {N_CONF} confirmations (at most {MAX_WAIT_CONF_MIN} min)")
        print(f"  write test-vectors/stagenet-<date>.json under {OUT_DIR}")
        print(f"  resume state: {args.state}")
        print("NOTHING WRITTEN. Re-run with --execute.")
        return
    run(args.state)


if __name__ == "__main__":
    main()
