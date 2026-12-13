#!/usr/bin/env bash
# The gate over a corpus of prompts collected by others, rebuilt outside the tree
# and compared with the head committed here.
#
#   python3 tools/fetch_gate.py && <the pip install -e command it prints>
#   python3 tools/fetch_outside_corpus.py && export OUTSIDE_CORPUS_ROOT=<the directory it prints>
#   bash examples/gate/outside/run.sh
#
# What is committed is record.json, the signed head of the record, and
# EXPECTED.json, what the derivation counted. Neither holds a prompt. On its
# own the head establishes nothing: its rows and inputs are not here. This
# script derives the inputs from the pinned corpus, has the gate decide each,
# and compares the head it gets with the committed one byte for byte. Then the
# rebuilt record is checked like any other, with every row decided again.
#
# The rebuilt record is written to $OUTSIDE_OUT, which must be outside this
# repository, by default a folder beside it. --write-head replaces the
# committed head and counts with the rebuilt ones; that is how they were made.
set -euo pipefail
cd "$(dirname "$0")/../../.."
HERE=examples/gate/outside
OUT="${OUTSIDE_OUT:-$(cd .. && pwd)/outside-corpus-record}"
rm -rf "$OUT"; mkdir -p "$OUT"

python3 $HERE/build_outside.py "$OUT"
python3 -m emitters.sir --policy "$OUT/policy.json" --inputs "$OUT/inputs.jsonl" --out "$OUT/run" --record-id gate-outside-corpus-2026-11-23 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-23T05:00:00Z
if [ "${1:-}" = "--write-head" ]; then
  cp "$OUT/run/record.json" $HERE/record.json
  cp "$OUT/derivation.json" $HERE/EXPECTED.json
fi
cmp "$OUT/run/record.json" $HERE/record.json
echo "the rebuilt record's head is byte for byte the committed one"
cmp "$OUT/derivation.json" $HERE/EXPECTED.json
echo "the derivation counted what EXPECTED.json has"
python3 -m dr.verify "$OUT/run" --registry examples/keys/registry.json --replay emitters.sir
python3 $HERE/figures.py
