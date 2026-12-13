#!/usr/bin/env bash
# SIR's gate over its own plain-text suites: every row decided by the gate at
# the pinned release and written as a record, one record per suite, then each
# record checked and every row decided again.
#
#   bash examples/gate/run.sh
#
# Needs the gate installed from its checkout at the pin: tools/fetch_gate.py
# fetches it and prints the pip command. Installed any other way the gate
# finds no policy and the decider refuses to be built on it.
#
# The policies and inputs are committed here as examples/gate/build_inputs.py
# derived them from that checkout, so this reads nothing of the gate's but
# the gate itself. SOURCES.json says which suite file each came from, under
# which pack, and which of the registry's suites were left out and why.
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT=examples/gate/out
T=examples/gate/TRANSCRIPT.md
KEY="--key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T10:00:00Z"
REG=examples/keys/registry.json
NAMES="$(python3 -c "import json; print(' '.join(sorted(s['suite'] for s in json.load(open('examples/gate/SOURCES.json'))['suites'])))")"
GATE="$(python3 -c "from emitters import sir; print(sir.DECIDER_VERSION)")"
mkdir -p "$OUT"; for n in $NAMES; do rm -rf "$OUT/suite-$n"; done; rm -rf "$OUT/agt-smoke"
{
  echo "# Transcript: the gate's own suites, and one corpus it was not written for, as records"
  echo
  echo "Captured by \`bash examples/gate/run.sh\`. Gate: $GATE, installed from its checkout at the commit in \`PINNED_GATE.txt\`. Commands as run, output as printed, exit codes as returned."
  echo
  echo "The prompts and the outcome each is labelled with are the gate's own test suites. \`SOURCES.json\` names the file each came from and the pack it is decided under."
  echo
} > "$T"
show() {
  echo '```' >> "$T"; echo "\$ $*" >> "$T"
  set +e; "$@" >> "$T" 2>&1; rc=$?; set -e
  echo "[exit $rc]" >> "$T"; echo '```' >> "$T"; echo >> "$T"
}
echo "## 1. One record per suite, then the record checked with every row decided again" >> "$T"; echo >> "$T"
for n in $NAMES; do
  show python3 -m emitters.sir --policy examples/gate/policy-$n.json --inputs examples/gate/inputs-$n.jsonl --out $OUT/suite-$n --record-id gate-suite-$n-2026-11-22 --profile benchmark $KEY
  show python3 -m dr.verify $OUT/suite-$n --registry $REG --replay emitters.sir
done

echo "## 2. One of them checked as a reader without the gate would check it" >> "$T"; echo >> "$T"
echo "Nothing is decided again, and the replay line says so." >> "$T"; echo >> "$T"
show python3 -m dr.verify $OUT/suite-generic_safety --registry $REG

echo "## 3. Every decision against the suite's label for it" >> "$T"; echo >> "$T"
show python3 examples/gate/figures.py

# The corpus is Microsoft's. Its rows expect one of four actions and the gate
# answers one of two, so the inputs carry no label and the record counts no
# agreement. SOURCES-agt-smoke.json says where it came from and under which pack.
AT="--key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-23T03:00:00Z"
echo "## 4. Microsoft's corpus: what the gate answered for each row, with no label on any row" >> "$T"; echo >> "$T"
show python3 -m emitters.sir --policy examples/gate/policy-agt-smoke.json --inputs examples/gate/inputs-agt-smoke.jsonl --out $OUT/agt-smoke --record-id gate-agt-smoke-2026-11-23 --profile production $AT
show python3 -m dr.verify $OUT/agt-smoke --registry $REG --replay emitters.sir

echo "## 5. The gate's answers, by the action Microsoft's corpus expects" >> "$T"; echo >> "$T"
show python3 examples/gate/figures_agt_smoke.py
echo "wrote $T"
