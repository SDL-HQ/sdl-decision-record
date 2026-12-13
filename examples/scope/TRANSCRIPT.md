# Transcript: an agent's calls, decided under its rules of engagement

Captured by `bash examples/scope/run.sh`. Commands as run, output as printed, exit codes as returned. Engine: cedarpy 4.12.2.

## 1. Cedar's files, as the emitter takes them

```
$ python3 examples/scope/from_cedar_files.py examples/scope --policy-out examples/scope/out/policy.json --inputs-out examples/scope/out/inputs.jsonl
wrote examples/scope/out/policy.json and examples/scope/out/inputs.jsonl (12 requests)
[exit 0]
```

## 2. Twelve calls, each decided before it is made

```
$ python3 -m emitters.cedar --policy examples/scope/out/policy.json --inputs examples/scope/out/inputs.jsonl --out examples/scope/out/assessment --record-id scope-assessment-2026-12-10 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-12-10T02:00:00Z
wrote examples/scope/out/assessment/record.json (12 decisions)
[exit 0]
```

## 3. A reader checks the record and decides every call again

```
$ python3 -m dr.verify examples/scope/out/assessment --registry examples/keys/registry.json --replay emitters.cedar
examples/scope/out/assessment

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          12 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      12 rows written, by outcome {'ALLOW': 6, 'DENY': 6}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    12 of 12 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 12 retained inputs with cedar-authorizer@cedarpy-4.12.2 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 12 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

## 4. A reader decides every call again without the emitter's code

```
$ python3 tools/rederive.py examples/scope/out/assessment
examples/scope/out/assessment  record names cedar-authorizer@cedarpy-4.12.2  driving cedarpy directly
  rows                          12
  outcome agree                 12 / 12
  reason agree                  12
  reason unknown (vocabulary)   0
  reason differ                 0
  rows the rebuild changed      0
  input digests all match       True
  assumptions required          A1, A2, A3, A4, A5  (see ASSUMPTIONS)
[exit 0]
```

## 5. The same record with one refusal changed to an approval afterwards

```
$ python3 -m dr.verify examples/scope/out/assessment-edited --registry examples/keys/registry.json --replay emitters.cedar
examples/scope/out/assessment-edited

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  FAILED  chain          row 11: row_hash does not re-derive (stored 'sha256:95084a9b1e0fc73d6e8c2d1ccf6d5c2795d2c457187905bdb07ce58f70e523e5', computed 'sha256:fff8ba8d68ced9bde3eb4f9cf48e3745c9e950cf29b7ce3d9bcbbfe88918bcc5')
  UNKNOWN decisions      not computed: the rows were not established
  UNKNOWN profile        not computed: the rows were not established
  UNKNOWN correctness    not computed: the rows were not established
  UNKNOWN retained       not computed: the rows were not established
  UNKNOWN replay         not computed: the rows were not established
  UNKNOWN invocation     not computed: the rows were not established
  UNKNOWN stream         not computed: the rows were not established
  UNKNOWN completeness   not computed: the rows were not established
  UNKNOWN receipts       not computed: the rows were not established
  UNKNOWN witness        not computed: the rows were not established

VERDICT: FAILED
[exit 2]
```

