# Transcript: a decider SDL did not write

Captured by `bash examples/acs/run.sh`. Engine: Version: 1.21.3. Commands as run, output as printed, exit codes as returned.

The policies are Microsoft's, from the examples of its Agent Governance Toolkit at the commit in `PINNED_AGT.txt`, and so are the inputs and the decision each is labelled with. `SOURCES.json` names the file or the test every input came from.

## 1. The bank agent: nine canonical policy inputs, labelled from the table in its own demo

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-bank_agent.json --inputs examples/acs/inputs-bank_agent.jsonl --out examples/acs/out/bank_agent --record-id acs-bank_agent-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/bank_agent/record.json (9 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/bank_agent --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/bank_agent

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          9 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      9 rows written, by outcome {'ALLOW': 4, 'ESCALATE': 1, 'TRANSFORM': 3, 'WARN': 1}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    9 of 9 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 9 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 9 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

## 2. Ten further examples: the inputs and expected decisions written in their own Rego tests

These are small partial inputs written for unit tests. They are not inputs a host produced.

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-coding_agent.json --inputs examples/acs/inputs-coding_agent.jsonl --out examples/acs/out/coding_agent --record-id acs-coding_agent-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/coding_agent/record.json (4 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/coding_agent --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/coding_agent

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          4 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      4 rows written, by outcome {'ALLOW': 1, 'DENY': 1, 'TRANSFORM': 2}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    4 of 4 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 4 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 4 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-records_agent.json --inputs examples/acs/inputs-records_agent.jsonl --out examples/acs/out/records_agent --record-id acs-records_agent-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/records_agent/record.json (4 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/records_agent --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/records_agent

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          4 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      4 rows written, by outcome {'ALLOW': 1, 'TRANSFORM': 3}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    4 of 4 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 4 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 4 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-research_agent.json --inputs examples/acs/inputs-research_agent.jsonl --out examples/acs/out/research_agent --record-id acs-research_agent-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/research_agent/record.json (4 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/research_agent --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/research_agent

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          4 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      4 rows written, by outcome {'DENY': 1, 'TRANSFORM': 2, 'WARN': 1}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    4 of 4 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 4 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 4 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-support_agent.json --inputs examples/acs/inputs-support_agent.jsonl --out examples/acs/out/support_agent --record-id acs-support_agent-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/support_agent/record.json (4 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/support_agent --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/support_agent

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          4 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      4 rows written, by outcome {'ALLOW': 1, 'DENY': 2, 'WARN': 1}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    4 of 4 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 4 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 4 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-bank_manager.json --inputs examples/acs/inputs-bank_manager.jsonl --out examples/acs/out/bank_manager --record-id acs-bank_manager-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/bank_manager/record.json (3 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/bank_manager --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/bank_manager

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          3 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      3 rows written, by outcome {'DENY': 1, 'TRANSFORM': 2}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    3 of 3 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 3 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 3 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-document_dlp.json --inputs examples/acs/inputs-document_dlp.jsonl --out examples/acs/out/document_dlp --record-id acs-document_dlp-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/document_dlp/record.json (7 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/document_dlp --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/document_dlp

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          7 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      7 rows written, by outcome {'ALLOW': 1, 'DENY': 1, 'TRANSFORM': 5}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    7 of 7 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 7 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 7 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-workiq_collaboration_dlp.json --inputs examples/acs/inputs-workiq_collaboration_dlp.jsonl --out examples/acs/out/workiq_collaboration_dlp --record-id acs-workiq_collaboration_dlp-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/workiq_collaboration_dlp/record.json (3 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/workiq_collaboration_dlp --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/workiq_collaboration_dlp

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          3 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      3 rows written, by outcome {'DENY': 1, 'TRANSFORM': 2}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    3 of 3 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 3 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 3 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-autogen_team_quickstart.json --inputs examples/acs/inputs-autogen_team_quickstart.jsonl --out examples/acs/out/autogen_team_quickstart --record-id acs-autogen_team_quickstart-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/autogen_team_quickstart/record.json (3 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/autogen_team_quickstart --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/autogen_team_quickstart

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          3 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      3 rows written, by outcome {'DENY': 1, 'TRANSFORM': 2}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    3 of 3 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 3 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 3 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-crewai_invoice_quickstart.json --inputs examples/acs/inputs-crewai_invoice_quickstart.jsonl --out examples/acs/out/crewai_invoice_quickstart --record-id acs-crewai_invoice_quickstart-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/crewai_invoice_quickstart/record.json (3 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/crewai_invoice_quickstart --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/crewai_invoice_quickstart

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          3 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      3 rows written, by outcome {'DENY': 1, 'TRANSFORM': 2}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    3 of 3 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 3 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 3 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.acs_rego --policy examples/acs/policy-langchain_quickstart.json --inputs examples/acs/inputs-langchain_quickstart.jsonl --out examples/acs/out/langchain_quickstart --record-id acs-langchain_quickstart-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T01:00:00Z
wrote examples/acs/out/langchain_quickstart/record.json (3 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/acs/out/langchain_quickstart --registry examples/keys/registry.json --replay emitters.acs_rego
examples/acs/out/langchain_quickstart

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          3 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      3 rows written, by outcome {'DENY': 1, 'TRANSFORM': 2}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    3 of 3 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 3 retained inputs with acs-rego@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 3 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

## 3. Every decision against the decision Microsoft states for it

```
$ python3 examples/acs/agreement.py
autogen_team_quickstart: 3 of 3 agree
bank_agent: 9 of 9 agree
bank_manager: 3 of 3 agree
coding_agent: 4 of 4 agree
crewai_invoice_quickstart: 3 of 3 agree
document_dlp: 7 of 7 agree
langchain_quickstart: 3 of 3 agree
records_agent: 4 of 4 agree
research_agent: 4 of 4 agree
support_agent: 4 of 4 agree
workiq_collaboration_dlp: 3 of 3 agree
all: 47 of 47 agree
[exit 0]
```

