#!/usr/bin/env bash
# A decider SDL did not write: Microsoft's Agent Control Specification example
# policies, with Microsoft's inputs and the decisions Microsoft states for
# them, re-decided by the OPA engine and written as records.
#
#   OPA_BIN=/path/to/opa bash examples/acs/run.sh
#
# The policies and inputs are committed here as examples/acs/build_inputs.py
# derived them from the pinned examples (examples/acs/PINNED_AGT.txt), so this
# needs the engine and nothing of Microsoft's. SOURCES.json says where each
# input came from: the bank agent's nine are canonical policy inputs, and the
# rest are inputs written in the examples' own Rego tests.
set -euo pipefail
cd "$(dirname "$0")/../.."
: "${OPA_BIN:?set OPA_BIN to an opa binary}"
OUT=examples/acs/out
T=examples/acs/TRANSCRIPT.md
KEY="--key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z"
REG=examples/keys/registry.json
NAMES="bank_agent coding_agent records_agent research_agent support_agent bank_manager document_dlp workiq_collaboration_dlp autogen_team_quickstart crewai_invoice_quickstart langchain_quickstart"
mkdir -p "$OUT"; for n in $NAMES; do rm -rf "$OUT/$n"; done
{
  echo "# Transcript: a decider SDL did not write"
  echo
  echo "Captured by \`bash examples/acs/run.sh\`. Engine: $($OPA_BIN version | sed -n 1p). Commands as run, output as printed, exit codes as returned."
  echo
  echo "The policies are Microsoft's, from the examples of its Agent Governance Toolkit at the commit in \`PINNED_AGT.txt\`, and so are the inputs and the decision each is labelled with. \`SOURCES.json\` names the file or the test every input came from."
  echo
} > "$T"
show() {
  local line="$*"; line="${line//$OPA_BIN/\$OPA_BIN}"
  echo '```' >> "$T"; echo "\$ $line" >> "$T"
  set +e; "$@" >> "$T" 2>&1; rc=$?; set -e
  echo "[exit $rc]" >> "$T"; echo '```' >> "$T"; echo >> "$T"
}
echo "## 1. The bank agent: nine canonical policy inputs, labelled from the table in its own demo" >> "$T"; echo >> "$T"
show python3 -m emitters.acs_rego --policy examples/acs/policy-bank_agent.json --inputs examples/acs/inputs-bank_agent.jsonl --out $OUT/bank_agent --record-id acs-bank_agent-2026-11-22 --profile benchmark $KEY
show python3 -m dr.verify $OUT/bank_agent --registry $REG --replay emitters.acs_rego

echo "## 2. Ten further examples: the inputs and expected decisions written in their own Rego tests" >> "$T"; echo >> "$T"
echo "These are small partial inputs written for unit tests. They are not inputs a host produced." >> "$T"; echo >> "$T"
for n in $NAMES; do
  [ "$n" = bank_agent ] && continue
  show python3 -m emitters.acs_rego --policy examples/acs/policy-$n.json --inputs examples/acs/inputs-$n.jsonl --out $OUT/$n --record-id acs-$n-2026-11-22 --profile benchmark $KEY
  show python3 -m dr.verify $OUT/$n --registry $REG --replay emitters.acs_rego
done

echo "## 3. Every decision against the decision Microsoft states for it" >> "$T"; echo >> "$T"
show python3 examples/acs/agreement.py
echo "wrote $T"
