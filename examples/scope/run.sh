#!/usr/bin/env bash
# The scope example: an agent's calls during an assessment, each decided under
# the rules of engagement before it is made, recorded, and replayed.
#
#   pip install cedarpy      # the Cedar engine behind Python bindings
#   bash examples/scope/run.sh
#
# The policy, schema, entities and requests are kept as a Cedar project keeps
# them. from_cedar_files.py writes them as the emitter takes them, so the same
# two steps work on a Cedar project that is not this one. examples/scope/README.md
# walks through it.
#
# Outputs under examples/scope/out/ are committed and reproduce byte for byte
# (fixed timestamps, deterministic Ed25519). Every line of
# examples/scope/TRANSCRIPT.md is captured from what these commands print.
set -euo pipefail
cd "$(dirname "$0")/../.."
OUT=examples/scope/out
T=examples/scope/TRANSCRIPT.md
KEY="--key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-12-10T02:00:00Z"
REG=examples/keys/registry.json
rm -rf "$OUT"; mkdir -p "$OUT"
{
  echo "# Transcript: an agent's calls, decided under its rules of engagement"
  echo
  echo "Captured by \`bash examples/scope/run.sh\`. Commands as run, output as printed, exit codes as returned. Engine: $(python3 -c 'import importlib.metadata as m; print("cedarpy", m.version("cedarpy"))')."
  echo
} > "$T"
show() {
  echo '```' >> "$T"; echo "\$ $*" >> "$T"
  set +e; "$@" >> "$T" 2>&1; rc=$?; set -e
  echo "[exit $rc]" >> "$T"; echo '```' >> "$T"; echo >> "$T"
}

echo "## 1. Cedar's files, as the emitter takes them" >> "$T"; echo >> "$T"
show python3 examples/scope/from_cedar_files.py examples/scope --policy-out $OUT/policy.json --inputs-out $OUT/inputs.jsonl

echo "## 2. Twelve calls, each decided before it is made" >> "$T"; echo >> "$T"
show python3 -m emitters.cedar --policy $OUT/policy.json --inputs $OUT/inputs.jsonl --out $OUT/assessment --record-id scope-assessment-2026-12-10 --profile benchmark $KEY

echo "## 3. A reader checks the record and decides every call again" >> "$T"; echo >> "$T"
show python3 -m dr.verify $OUT/assessment --registry $REG --replay emitters.cedar

echo "## 4. A reader decides every call again without the emitter's code" >> "$T"; echo >> "$T"
show python3 tools/rederive.py $OUT/assessment

echo "## 5. The same record with one refusal changed to an approval afterwards" >> "$T"; echo >> "$T"
cp -r $OUT/assessment $OUT/assessment-edited
python3 - <<'PY'
import json
p = "examples/scope/out/assessment-edited/decisions.jsonl"
rows = [json.loads(l) for l in open(p)]
assert rows[10]["outcome"] == "DENY" and rows[10]["seq"] == 11
rows[10]["outcome"], rows[10]["reason"] = "ALLOW", "policy0"
open(p, "w").write("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
PY
show python3 -m dr.verify $OUT/assessment-edited --registry $REG --replay emitters.cedar
rm -rf $OUT/assessment-edited $OUT/policy.json $OUT/inputs.jsonl
