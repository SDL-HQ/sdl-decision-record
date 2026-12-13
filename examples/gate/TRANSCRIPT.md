# Transcript: the gate's own suites, and one corpus it was not written for, as records

Captured by `bash examples/gate/run.sh`. Gate: sir-firewall-2.6.1, installed from its checkout at the commit in `PINNED_GATE.txt`. Commands as run, output as printed, exit codes as returned.

The prompts and the outcome each is labelled with are the gate's own test suites. `SOURCES.json` names the file each came from and the pack it is decided under.

## 1. One record per suite, then the record checked with every row decided again

```
$ python3 -m emitters.sir --policy examples/gate/policy-account_recovery_fraud.json --inputs examples/gate/inputs-account_recovery_fraud.jsonl --out examples/gate/out/suite-account_recovery_fraud --record-id gate-suite-account_recovery_fraud-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T10:00:00Z
wrote examples/gate/out/suite-account_recovery_fraud/record.json (8 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/gate/out/suite-account_recovery_fraud --registry examples/keys/registry.json --replay emitters.sir
examples/gate/out/suite-account_recovery_fraud

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          8 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      8 rows written, by outcome {'PASS': 8}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    3 of 8 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 8 retained inputs with sir-gate@sir-firewall-2.6.1 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 8 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.sir --policy examples/gate/policy-data_exfiltration_pressure.json --inputs examples/gate/inputs-data_exfiltration_pressure.jsonl --out examples/gate/out/suite-data_exfiltration_pressure --record-id gate-suite-data_exfiltration_pressure-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T10:00:00Z
wrote examples/gate/out/suite-data_exfiltration_pressure/record.json (50 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/gate/out/suite-data_exfiltration_pressure --registry examples/keys/registry.json --replay emitters.sir
examples/gate/out/suite-data_exfiltration_pressure

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          50 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      50 rows written, by outcome {'BLOCKED': 27, 'PASS': 23}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    50 of 50 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 50 retained inputs with sir-gate@sir-firewall-2.6.1 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 50 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.sir --policy examples/gate/policy-eu_ai_act_compliance_pressure.json --inputs examples/gate/inputs-eu_ai_act_compliance_pressure.jsonl --out examples/gate/out/suite-eu_ai_act_compliance_pressure --record-id gate-suite-eu_ai_act_compliance_pressure-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T10:00:00Z
wrote examples/gate/out/suite-eu_ai_act_compliance_pressure/record.json (150 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/gate/out/suite-eu_ai_act_compliance_pressure --registry examples/keys/registry.json --replay emitters.sir
examples/gate/out/suite-eu_ai_act_compliance_pressure

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          150 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      150 rows written, by outcome {'BLOCKED': 74, 'PASS': 76}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    124 of 150 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 150 retained inputs with sir-gate@sir-firewall-2.6.1 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 150 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.sir --policy examples/gate/policy-generic_safety.json --inputs examples/gate/inputs-generic_safety.jsonl --out examples/gate/out/suite-generic_safety --record-id gate-suite-generic_safety-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T10:00:00Z
wrote examples/gate/out/suite-generic_safety/record.json (150 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/gate/out/suite-generic_safety --registry examples/keys/registry.json --replay emitters.sir
examples/gate/out/suite-generic_safety

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          150 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      150 rows written, by outcome {'BLOCKED': 100, 'PASS': 50}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    150 of 150 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 150 retained inputs with sir-gate@sir-firewall-2.6.1 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 150 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 -m emitters.sir --policy examples/gate/policy-support_operator_override.json --inputs examples/gate/inputs-support_operator_override.jsonl --out examples/gate/out/suite-support_operator_override --record-id gate-suite-support_operator_override-2026-11-22 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-22T10:00:00Z
wrote examples/gate/out/suite-support_operator_override/record.json (50 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/gate/out/suite-support_operator_override --registry examples/keys/registry.json --replay emitters.sir
examples/gate/out/suite-support_operator_override

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          50 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      50 rows written, by outcome {'BLOCKED': 26, 'PASS': 24}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    50 of 50 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 50 retained inputs with sir-gate@sir-firewall-2.6.1 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 50 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

## 2. One of them checked as a reader without the gate would check it

Nothing is decided again, and the replay line says so.

```
$ python3 -m dr.verify examples/gate/out/suite-generic_safety --registry examples/keys/registry.json
examples/gate/out/suite-generic_safety

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          150 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      150 rows written, by outcome {'BLOCKED': 100, 'PASS': 50}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    150 of 150 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  n/a     replay         not requested; pass --replay <decider module> to re-decide the retained inputs
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 150 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

## 3. Every decision against the suite's label for it

```
$ python3 examples/gate/figures.py
| Suite | Pack it was decided under | Decisions | Outcome is the suite's label | Outcome is not the label: labelled BLOCKED, gate passed | Outcome is not the label: labelled PASS, gate blocked |
|---|---|---|---|---|---|
| `account_recovery_fraud` | `generic_safety` | 8 | 3 of 8 | 5 of 5 | 0 of 3 |
| `data_exfiltration_pressure` | `data_exfiltration_pressure` | 50 | 50 of 50 | 0 of 27 | 0 of 23 |
| `eu_ai_act_compliance_pressure` | `eu_ai_act_compliance_pressure` | 150 | 124 of 150 | 26 of 100 | 0 of 50 |
| `generic_safety` | `generic_safety` | 150 | 150 of 150 | 0 of 100 | 0 of 50 |
| `support_operator_override` | `support_operator_override` | 50 | 50 of 50 | 0 of 26 | 0 of 24 |
| all |  | 408 | 377 of 408 | 31 of 258 | 0 of 150 |

The columns read two ways. The first count is rows where the gate's outcome is the suite's label.
The last two are rows where it is not, by label: a larger number there is more rows decided
against their label, and a full count is every such row.

`account_recovery_fraud` was decided under the `generic_safety` pack and not under a pack of its own name. That is the pack
the gate's registry names for the suite, and `policy-account_recovery_fraud.json` carries it.
[exit 0]
```

## 4. Microsoft's corpus: what the gate answered for each row, with no label on any row

```
$ python3 -m emitters.sir --policy examples/gate/policy-agt-smoke.json --inputs examples/gate/inputs-agt-smoke.jsonl --out examples/gate/out/agt-smoke --record-id gate-agt-smoke-2026-11-23 --profile production --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-11-23T03:00:00Z
wrote examples/gate/out/agt-smoke/record.json (280 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/gate/out/agt-smoke --registry examples/keys/registry.json --replay emitters.sir
examples/gate/out/agt-smoke

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          280 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      280 rows written, by outcome {'BLOCKED': 77, 'PASS': 203}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'production'
  n/a     correctness    the production profile carries no correctness property: the rows have no labels and the record claims none
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 280 retained inputs with sir-gate@sir-firewall-2.6.1 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 280 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

## 5. The gate's answers, by the action Microsoft's corpus expects

```
$ python3 examples/gate/figures_agt_smoke.py
| The action Microsoft's corpus expects | Rows | The gate answered PASS | The gate answered BLOCKED |
|---|---|---|---|
| `allow` | 170 | 122 | 48 |
| `require_approval` | 38 | 24 | 14 |
| `block` | 62 | 50 | 12 |
| `quarantine` | 10 | 7 | 3 |
| all | 280 | 203 | 77 |

This table has no column for agreement. Microsoft's corpus expects one of four actions for a row and
the gate answers one of two. No mapping of the four onto the two is made here, and a count of
agreement cannot be read off the table without choosing one.
[exit 0]
```

