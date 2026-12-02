#!/usr/bin/env bash
# Sabotage probes for the outcall layer (milestone M2a).
#
# For each rule, re-introduce the defect in a throwaway copy of the working tree
# and run the tests that guard the rule. Each probe must turn them red; the
# unmodified copy must be green. A probe whose patch does not apply counts as a
# failure, so a renamed line cannot make a probe pass silently.
#
#   scripts/sabotage-m2a.sh
#
# Exit status 0 only if the baseline is green and every probe is red.
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
# A fixed path under target/ (ignored by git): the tests find their data via
# CARGO_MANIFEST_DIR, which is baked into cached test binaries.
WORK="$ROOT/target/sabotage-work"
mkdir -p "$WORK"
export CARGO_TARGET_DIR="$ROOT/target/sabotage"
export CARGO_TERM_COLOR=never

copy_tree() { # fresh copy of tracked + untracked (not ignored) files
  # tar -m: files get the current time, so cargo rebuilds the local crates and
  # never reuses a binary built from an earlier probe's patched source.
  rm -rf "$WORK/tree" && mkdir -p "$WORK/tree"
  (cd "$ROOT" && git ls-files -co --exclude-standard -z | xargs -0 tar -cf - ) | tar -xmf - -C "$WORK/tree"
}

patch_file() { # patch_file <file> <old> <new>: exactly one occurrence, or fail
  python3 - "$WORK/tree/$1" "$2" "$3" <<'EOF'
import sys
path, old, new = sys.argv[1:4]
s = open(path).read()
n = s.count(old)
if n != 1:
    sys.exit(f"patch does not apply to {path}: {n} occurrences")
open(path, "w").write(s.replace(old, new))
EOF
}

run_tests() { # run_tests <package> <cargo test args...>
  (cd "$WORK/tree" && cargo test -q -p "$@" >"$WORK/log" 2>&1)
}

FAILED=0
report() { printf '%-6s %s\n' "$1" "$2"; [[ "$1" == ok ]] || FAILED=1; }

copy_tree
if run_tests proofswap-outcall && run_tests proofswap_backend; then
  report ok "baseline: proofswap-outcall and proofswap_backend tests green"
else
  report FAIL "baseline is not green"; tail -30 "$WORK/log"; exit 1
fi

probe() { # probe <name> <file> <old> <new> [<file> <old> <new> ...] -- <package> <test args...>
  local name="$1"; shift
  copy_tree
  while [[ "$1" != "--" ]]; do
    if ! patch_file "$1" "$2" "$3"; then report FAIL "$name: patch did not apply"; return; fi
    shift 3
  done
  shift
  if run_tests "$@"; then
    report FAIL "$name: tests stayed GREEN"
  elif grep -qE 'error\[E|could not compile|No such file or directory' "$WORK/log"; then
    report FAIL "$name: red for the wrong reason (build error or missing file)"
    tail -20 "$WORK/log"
  else
    local red
    red=$(grep -oE '^test [a-z_:]+ \.\.\. FAILED|^    [a-z_:]+$' "$WORK/log" | sort -u | tr -s ' \n' ' ')
    report ok "$name: red ($red)"
  fi
}

T=crates/proofswap-outcall/src/transform.rs
A=crates/proofswap-outcall/src/agree.rs
C=crates/proofswap-outcall/src/check.rs

probe "transform lets a volatile field through (confirmations into the height)" "$T" \
  'Some(h) if h > 0 => h,' \
  'Some(h) if h > 0 => h + t.get("confirmations").and_then(Value::as_u64).unwrap_or(0),' \
  -- proofswap-outcall --test recorded volatile_fields

probe "coinbase / pruned: pruned_as_hex taken as the blob" "$T" \
  'return Observation::NoFullBlob { height };' \
  'return match decode_hex(field("pruned_as_hex")) { Ok(blob) => Observation::Mined { height, blob }, Err(_) => E(NodeError::Malformed) };' \
  -- proofswap-outcall --test recorded coinbase

probe "in_pool ignored (pool answer treated like a mined one)" "$T" \
  'Some(true) => return Observation::InPool,' \
  'Some(true) => {}' \
  -- proofswap-outcall --test recorded pool

probe "nodes disagree: a single answer wins" "$A" \
  'if votes >= needed {' \
  'if votes >= 1 {' \
  -- proofswap-outcall --test recorded agreement_all_different

probe "too few answers: no early rejection" "$A" \
  'if facts.len() < needed {' \
  'if facts.is_empty() {' \
  -- proofswap-outcall --test recorded agreement_too_few

# Both txid comparisons go: the explicit one in check.rs and the one inside
# verify_payment (it is handed the blob's own hash). That is the realistic bug:
# trusting whatever hash the blob has.
probe "txid: blob's own hash trusted instead of the claimed txid" \
  "$C" 'if computed != claim.txid {' 'if false {' \
  "$C" 'txid: claim.txid,
        tx_blob: &blob,' 'txid: computed,
        tx_blob: &blob,' \
  -- proofswap-outcall --test recorded tampered_blob

probe "candid file out of date" canisters/backend/proofswap_backend.did \
  'service : (InitArgs) -> {' \
  'service : (InitArgs) -> {
  extra_method : () -> ();' \
  -- proofswap_backend --lib candid_file

echo
[[ $FAILED -eq 0 ]] && echo "all probes red, baseline green" || echo "SOME PROBES FAILED"
exit $FAILED
