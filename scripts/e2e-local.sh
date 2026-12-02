#!/usr/bin/env bash
# End-to-end check of the outcall layer (milestone M2a) on a LOCAL icp network:
# real outcalls from the canister to Monero stagenet nodes, transform, t-of-k
# agreement, txid recomputation, OutProof check. Uses the M1b stagenet vectors.
#
#   icp network start -d                       # once, local network from icp.yaml
#   scripts/e2e-local.sh <node-url> <node-url> <node-url>
#
# Example with an own stagenet node on this machine plus two public nodes:
#   scripts/e2e-local.sh http://127.0.0.1:38081 https://<public-node>:38089 http://<public-node>:38089
#
# The local network accepts plain http and localhost; the IC mainnet does not
# (HTTPS with a valid certificate only, no private addresses).
#
# Reinstalls the canister `proofswap_backend` in the local environment. Never
# touches any other network.
set -euo pipefail
cd "$(dirname "$0")/.."

[[ $# -eq 3 ]] || { echo "usage: $0 <node-url> <node-url> <node-url>" >&2; exit 2; }
NODES=("$@")
VECTORS=test-vectors/stagenet-2026-12-02.json
PASS=0
FAIL=0
ok() { echo "PASS  $1"; PASS=$((PASS + 1)); }
bad() { echo "FAIL  $1"; echo "      got: $2" | head -20; FAIL=$((FAIL + 1)); }

deploy() { # deploy <node-url>...
  local list=""
  for n in "$@"; do list+="\"$n\"; "; done
  local out
  if ! out=$(icp deploy proofswap_backend --mode reinstall -y \
    --args "(record { nodes = vec { $list }; threshold = null; max_response_bytes = null })" 2>&1); then
    echo "$out" >&2
    exit 1
  fi
}

call() { icp canister call proofswap_backend "$@" 2>&1 || true; }
flat() { tr -d ' \n'; } # icp prints records on one or several lines

vec_field() { # vec_field <vector-name> <field>
  python3 -c 'import json,sys; d=json.load(open(sys.argv[1]))
v=[x for x in d["vectors"] if x["name"]==sys.argv[2]][0]; print(v[sys.argv[3]])' "$VECTORS" "$1" "$2"
}

check_args() { # check_args <vector-name> [txid-override]
  local txid="${2:-$(vec_field "$1" txid)}"
  printf '(record { txid = "%s"; payee_address = "%s"; message = "%s"; proof = "%s"; min_amount = %s : nat64 })' \
    "$txid" "$(vec_field "$1" address)" "$(vec_field "$1" message)" "$(vec_field "$1" proof)" "$(vec_field "$1" min_amount)"
}

expect() { # expect <name> <needle> <output>
  if [[ "$(echo "$3" | flat)" == *"$2"* ]]; then ok "$1"; else bad "$1" "$3"; fi
}

echo "== deploy with ${NODES[*]}"
deploy "${NODES[@]}"
expect "config: k=3, t=2" 'threshold=2:nat8' "$(call config '()')"

STD=$(vec_field std_ok txid)
out=$(call debug_fetch_tx "(\"$STD\")")
expect "fetch std payment: all 3 nodes mined at 2263296, agreed" \
  'agreed=variant{Ok=variant{Mined=record{height=2_263_296:nat64;blob_bytes=1_522:nat64;}}}' "$out"
n=$(echo "$out" | flat | grep -o 'outcome=variant{Mined=record{height=2_263_296' | wc -l)
[[ "$n" -eq 3 ]] && ok "fetch std payment: 3 of 3 per-node answers mined" || bad "3 per-node answers" "$out"

for v in std_ok sub_ok multi_sub_ok multi_std_ok; do
  want=$(vec_field "$v" min_amount)
  want_fmt=$(python3 -c 'import sys; print(f"{int(sys.argv[1]):_}")' "$want")
  expect "check $v: Ok, received $want, height 2263296" \
    "result=variant{Ok=record{height=2_263_296:nat64;received=${want_fmt}:nat64;}}" \
    "$(call debug_check_payment "$(check_args "$v")")"
done

expect "check std_wrong_message: InvalidProof" 'Err=variant{InvalidProof}' \
  "$(call debug_check_payment "$(check_args std_wrong_message)")"
expect "check std_insufficient: InsufficientAmount" 'Err=variant{InsufficientAmount=record{got=10_000_000_000:nat64;need=10_000_000_001:nat64;}}' \
  "$(call debug_check_payment "$(check_args std_insufficient)")"
expect "check coinbase: UnsupportedTx (nodes return only pruned_as_hex)" 'Err=variant{UnsupportedTx}' \
  "$(call debug_check_payment "$(check_args coinbase_unsupported)")"
expect "check unknown txid: TxNotFound" 'Err=variant{TxNotFound}' \
  "$(call debug_check_payment "$(check_args std_ok 00000000000000000000000000000000000000000000000000000000000000ab)")"

echo "== redeploy with two unreachable nodes (closed local ports)"
deploy "${NODES[0]}" "http://127.0.0.1:9" "http://127.0.0.1:1"
out=$(call debug_check_payment "$(check_args std_ok)")
expect "check std_ok with 2 of 3 nodes down: RpcUnavailable" 'Err=variant{RpcUnavailable}' "$out"
n=$(echo "$out" | flat | grep -o 'OutcallFailed' | wc -l)
[[ "$n" -eq 2 ]] && ok "two outcalls really failed" || bad "two OutcallFailed" "$out"

echo "== restore"
deploy "${NODES[@]}"
echo
echo "passed: $PASS  failed: $FAIL"
[[ $FAIL -eq 0 ]]
