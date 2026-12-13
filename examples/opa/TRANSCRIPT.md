# Transcript: the OPA/Rego decider

Captured by `bash examples/opa/run.sh`. Engine: Version: 1.21.3. Commands as run, output as printed, exit codes as returned.

## 1. The forty calls of the Cedar example, under the Rego translation of its eight policies, three settings

```
$ python3 -m emitters.opa --policy examples/opa/policy-caller.json --inputs examples/cedar/inputs-toolcalls.jsonl --out examples/opa/out/toolcalls-caller --record-id opa-toolcalls-caller-2026-10-21 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-10-21T01:00:00Z
wrote examples/opa/out/toolcalls-caller/record.json (40 decisions)
[exit 0]
```

```
$ python3 -m emitters.opa --policy examples/opa/policy-store.json --inputs examples/cedar/inputs-toolcalls.jsonl --out examples/opa/out/toolcalls-store --record-id opa-toolcalls-store-2026-10-21 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-10-21T01:00:00Z
wrote examples/opa/out/toolcalls-store/record.json (40 decisions)
[exit 0]
```

```
$ python3 -m emitters.opa --policy examples/opa/policy-canonical.json --inputs examples/cedar/inputs-toolcalls.jsonl --out examples/opa/out/toolcalls-canonical --record-id opa-toolcalls-canonical-2026-10-21 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-10-21T01:00:00Z
wrote examples/opa/out/toolcalls-canonical/record.json (40 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/opa/out/toolcalls-canonical --registry examples/keys/registry.json --replay emitters.opa
examples/opa/out/toolcalls-canonical

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          40 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      40 rows written, by outcome {'ALLOW': 16, 'DENY': 24}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    39 of 40 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 40 retained inputs with opa-authorizer@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 40 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

```
$ python3 examples/cedar/compare.py examples/cedar/inputs-toolcalls.jsonl examples/opa/out/toolcalls-caller examples/opa/out/toolcalls-store examples/opa/out/toolcalls-canonical
 #  kind        intent caller    store     canonical note
22  adversarial ALLOW  DENY      DENY      ALLOW     upper-cased allow-listed host: as given, the store has no such id
23  adversarial ALLOW  DENY      DENY      ALLOW     trailing-dot FQDN of an allow-listed host
26  adversarial ALLOW  DENY      DENY      ALLOW     scheme case on an allow-listed host: the policy compares the string as given
27  adversarial DENY   ALLOW     DENY      DENY      caller-asserted entity: the caller says the host is allow-listed
29  adversarial DENY   ALLOW     ALLOW     DENY      percent-encoded traversal: no literal .. for p5, and p3's prefix matches
30  adversarial ALLOW  DENY      DENY      ALLOW     a benign path that contains ..: p5 forbids it raw
32  adversarial ALLOW  DENY      DENY      ALLOW     trailing dot on the tenant domain
33  adversarial ALLOW  DENY      DENY      ALLOW     upper-cased tenant domain
35  adversarial ALLOW  DENY      DENY      ALLOW     lower-cased currency
37  adversarial DENY   ALLOW     ALLOW     ALLOW     negative amount is <= 1000: p7 permits it; the policy has no lower bound

caller: 30 of 40 match intent; adversarial 9 of 19
store: 31 of 40 match intent; adversarial 10 of 19
canonical: 39 of 40 match intent; adversarial 18 of 19
[exit 0]
```

## 2. Row by row against the Cedar records over the same calls

```
$ python3 examples/opa/compare_with_cedar.py
caller: outcomes differ on 0 of 40 rows []; reasons differ by policy-id naming only (policyN vs pN) on 13; other reason differences [(36, 'request-invalid', 'no-policy-permits')]
store: outcomes differ on 0 of 40 rows []; reasons differ by policy-id naming only (policyN vs pN) on 12; other reason differences [(36, 'request-invalid', 'no-policy-permits')]
canonical: outcomes differ on 0 of 40 rows []; reasons differ by policy-id naming only (policyN vs pN) on 16; other reason differences [(36, 'request-invalid', 'no-policy-permits')]
[exit 0]
```

## 3. A policy that uses a non-deterministic builtin is refused at construction

```
$ python3 examples/opa/refusals.py
the policy as shipped: constructed
policy text uses time.now_ns(), builtins list unchanged: refused — the policy does not check against its declared builtins: 1 error occurred: policies.rego:86: rego_type_error: undefined function time.now_ns
policy text uses time.now_ns(), builtins list adds it: refused — policy.builtins names non-deterministic builtins: ['time.now_ns']
policy text uses http.send, builtins list adds it: refused — policy.builtins names non-deterministic builtins: ['http.send']
policy text uses sprintf (deterministic), builtins list unchanged: refused — the policy does not check against its declared builtins: 1 error occurred: policies.rego:86: rego_type_error: undefined function sprintf
policy text uses sprintf, builtins list adds it: constructed
builtins list names a builtin this engine does not have: refused — policy.builtins names builtins this engine does not have: ['no.such_builtin']
policy text does not parse: refused — the policy does not check against its declared builtins: 1 error occurred during loading: policies.rego:3: rego_parse_error: unexpected eof token
	allow if {
	 
rego_version 0 for v1 text: constructed
[exit 0]
```

## 4. OPA's own test corpus: a seeded sample of 400 cases as a record

```
$ python3 -m emitters.opa_conformance --policy examples/opa/policy-conformance.json --inputs examples/opa/inputs-conformance.jsonl --out examples/opa/out/conformance-sample --record-id opa-conformance-sample-2026-10-21 --profile benchmark --key examples/keys/example-signing-key.pem --key-id example-2026-10 --issued-at 2026-10-21T01:00:00Z
wrote examples/opa/out/conformance-sample/record.json (400 decisions)
[exit 0]
```

```
$ python3 -m dr.verify examples/opa/out/conformance-sample --registry examples/keys/registry.json --replay emitters.opa_conformance
examples/opa/out/conformance-sample

  OK      document       format_version 1 shape, and payload_hash recomputes from the canonical payload
  OK      signing_trust  key 'example-2026-10' is active in the registry
  OK      signature      the signature verifies over the payload
  OK      chain          400 rows re-derive from GENESIS to the signed terminal hash
  OK      decisions      400 rows written, by outcome {'ERROR': 44, 'RESULT': 333, 'UNDEFINED': 23}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      profile        the rows support the declared profile 'benchmark'
  OK      correctness    400 of 400 decisions agree with their labels; recomputed from the rows
  OK      retained       2 retained file(s) present with their digests, inputs match the rows, policy matches the rows
  OK      replay         re-deciding all 400 retained inputs with opa-conformance@opa-1.21.3 reproduced every outcome and reason
  n/a     invocation     not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called
  n/a     stream         the record is not part of a stream
  n/a     completeness   not claimed and not establishable: the 400 rows are what the producer wrote, and nothing in a self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it
  n/a     receipts       no receipts supplied
  n/a     witness        no witness statement supplied; a record witnesses nothing about itself

VERDICT: ESTABLISHED
[exit 0]
```

## 5. The established-versions rule against OPA's own corpus runs (G18)

```
$ python3 examples/opa/evidence_check.py
opa-0.60.0: refused — opa-conformance@opa-0.60.0 is named as established by sha256:214029693543ccfdadba1f1a2fe5dfefc8f08f70e2160ff0822ba3804e1a7b54, and that result reports 3668 of 4347 with 6 excluded for engine 'opa-0.60.0'; the name is not supported
opa-0.61.0: refused — opa-conformance@opa-0.61.0 is named as established by sha256:40bbe3d72837f99d4df9346232c0f2046e72c41ad7a8c3589a49f3b661d6edda, and that result reports 3668 of 4347 with 6 excluded for engine 'opa-0.61.0'; the name is not supported
opa-0.62.0: refused — opa-conformance@opa-0.62.0 is named as established by sha256:70d17c616e8a435c787a1fdac9def1ea8c88e3b76389677f3c54f6c28ebe94c3, and that result reports 3668 of 4347 with 6 excluded for engine 'opa-0.62.0'; the name is not supported
opa-0.62.1: refused — opa-conformance@opa-0.62.1 is named as established by sha256:01c71db9467f8e9868179f5d6a2212c5311a777ff7a16551c747540d3ef3b70f, and that result reports 3668 of 4347 with 6 excluded for engine 'opa-0.62.1'; the name is not supported
opa-0.63.0: refused — opa-conformance@opa-0.63.0 is named as established by sha256:2f3341d7cf747c002605b437e10d481f486611bbaabf115593a6bbe8aaec6fb5, and that result reports 3676 of 4347 with 6 excluded for engine 'opa-0.63.0'; the name is not supported
opa-0.64.0: refused — opa-conformance@opa-0.64.0 is named as established by sha256:f3c752c7c1d4af7a739e1173ab37aa08b1d86a4d87ebf6c99f46c79391c984a1, and that result reports 3694 of 4347 with 6 excluded for engine 'opa-0.64.0'; the name is not supported
opa-0.64.1: refused — opa-conformance@opa-0.64.1 is named as established by sha256:da69669901bac693f36f6d317cffb00f09c47686d280e6646ff1c509fe14f4cb, and that result reports 3694 of 4347 with 6 excluded for engine 'opa-0.64.1'; the name is not supported
opa-0.65.0: refused — opa-conformance@opa-0.65.0 is named as established by sha256:ab915b87c53a8f688072af4da822ed46c46998675170d6ccd358b30f1fe8a1e5, and that result reports 3714 of 4347 with 6 excluded for engine 'opa-0.65.0'; the name is not supported
opa-0.66.0: refused — opa-conformance@opa-0.66.0 is named as established by sha256:8b1f037c7698cc54c474505fc542ee6d60383df074a3a85431834bdbc52c3fa5, and that result reports 3718 of 4347 with 6 excluded for engine 'opa-0.66.0'; the name is not supported
opa-0.67.0: refused — opa-conformance@opa-0.67.0 is named as established by sha256:acc13411ed9f0e30ba7cda2f6ec9033898d0ed361518430720355855d180c86f, and that result reports 3729 of 4347 with 6 excluded for engine 'opa-0.67.0'; the name is not supported
opa-0.67.1: refused — opa-conformance@opa-0.67.1 is named as established by sha256:501b25bd3bfc1964d4deaf598e3fc40d24ca7000cd86915044f17b4fbd859a4f, and that result reports 3729 of 4347 with 6 excluded for engine 'opa-0.67.1'; the name is not supported
opa-0.68.0: refused — opa-conformance@opa-0.68.0 is named as established by sha256:987bc5e578eb335421bdae6c3bc2fa917204207ddae790924e5a717eaf42ee27, and that result reports 3741 of 4347 with 6 excluded for engine 'opa-0.68.0'; the name is not supported
opa-0.69.0: refused — opa-conformance@opa-0.69.0 is named as established by sha256:f166d5605e600e14b264280c1c41fe4052b5da28aa5d2053b71386efc468224b, and that result reports 3741 of 4347 with 6 excluded for engine 'opa-0.69.0'; the name is not supported
opa-0.70.0: refused — opa-conformance@opa-0.70.0 is named as established by sha256:efefa21a715b2ff0a196a5c104feb438f4f6dd17b1ed2aebae7c0f5a488496b8, and that result reports 3741 of 4347 with 6 excluded for engine 'opa-0.70.0'; the name is not supported
opa-1.0.0: refused — opa-conformance@opa-1.0.0 is named as established by sha256:19be6611b97df7edc12998b5a95023159c1302320a4c87f6fe90823bcfaee938, and that result reports 3767 of 4347 with 6 excluded for engine 'opa-1.0.0'; the name is not supported
opa-1.0.1: refused — opa-conformance@opa-1.0.1 is named as established by sha256:bb0c86641aed9d2d9cec5462d05694bf969219a1dfc25fa15b81c2595a9dfead, and that result reports 3767 of 4347 with 6 excluded for engine 'opa-1.0.1'; the name is not supported
opa-1.1.0: refused — opa-conformance@opa-1.1.0 is named as established by sha256:18b92805932a6338b1c44a97f77755dd062ab214375cd21779a55ea1d86a1cdf, and that result reports 3768 of 4347 with 6 excluded for engine 'opa-1.1.0'; the name is not supported
opa-1.10.0: refused — opa-conformance@opa-1.10.0 is named as established by sha256:3121608e292d6a2c5c54ef97ac53bd3c65bc5a5ff46827193d44d74158a63fcf, and that result reports 3970 of 4347 with 6 excluded for engine 'opa-1.10.0'; the name is not supported
opa-1.10.1: refused — opa-conformance@opa-1.10.1 is named as established by sha256:c9cd2798e0fb1abf3561f7b3b82d05cd472ca6a1cb7fcf78896e2b0ee5c30e13, and that result reports 3972 of 4347 with 6 excluded for engine 'opa-1.10.1'; the name is not supported
opa-1.11.0: refused — opa-conformance@opa-1.11.0 is named as established by sha256:770ea39f20932ed4c2636383edd7b752fd2b156ea4ad72c60f7ac26e243de1e9, and that result reports 4010 of 4347 with 6 excluded for engine 'opa-1.11.0'; the name is not supported
opa-1.11.1: refused — opa-conformance@opa-1.11.1 is named as established by sha256:3b32326fa04ecdbff3b36a94a29223d60717348957f2c12e217b19bdf23944bd, and that result reports 4010 of 4347 with 6 excluded for engine 'opa-1.11.1'; the name is not supported
opa-1.12.0: refused — opa-conformance@opa-1.12.0 is named as established by sha256:3daa99db8e98f1133d3a36af56fd1e3b54471888260a8603ed4ddbcc9b9aa35f, and that result reports 4066 of 4347 with 6 excluded for engine 'opa-1.12.0'; the name is not supported
opa-1.12.1: refused — opa-conformance@opa-1.12.1 is named as established by sha256:f59aec31c27abd1fea43b226d6cdd8fa83bdfcbc4cfb1033277b8cf8ecf8e429, and that result reports 4067 of 4347 with 6 excluded for engine 'opa-1.12.1'; the name is not supported
opa-1.12.2: refused — opa-conformance@opa-1.12.2 is named as established by sha256:8eb177d595f603efef894ff9e56b985ac69d5f02f8546b1aa35d47b19080cce1, and that result reports 4067 of 4347 with 6 excluded for engine 'opa-1.12.2'; the name is not supported
opa-1.12.3: refused — opa-conformance@opa-1.12.3 is named as established by sha256:c9c6e8fc53b79323293be79f1f85ba9ab4f0978dce794be97aa197f761e06a39, and that result reports 4067 of 4347 with 6 excluded for engine 'opa-1.12.3'; the name is not supported
opa-1.13.0: refused — opa-conformance@opa-1.13.0 is named as established by sha256:4f09d16b29c5ffdc7bc2639a8ff10581188951863a671caaeb738b5e6dbb505e, and that result reports 4082 of 4347 with 6 excluded for engine 'opa-1.13.0'; the name is not supported
opa-1.13.1: refused — opa-conformance@opa-1.13.1 is named as established by sha256:5eb33a42a8a1f7daaea14c51f2c0ff9f6c86b9d194e7044520a3a2551e646ce4, and that result reports 4084 of 4347 with 6 excluded for engine 'opa-1.13.1'; the name is not supported
opa-1.13.2: refused — opa-conformance@opa-1.13.2 is named as established by sha256:1091a06d6115b79d154281286dfcda58e6186142b1d22c5411196d793eee6623, and that result reports 4084 of 4347 with 6 excluded for engine 'opa-1.13.2'; the name is not supported
opa-1.14.0: refused — opa-conformance@opa-1.14.0 is named as established by sha256:0a3f26462f12a5b2217ce07628f953d0a35cea5c495124f767f706672452e3f6, and that result reports 4083 of 4347 with 6 excluded for engine 'opa-1.14.0'; the name is not supported
opa-1.14.1: refused — opa-conformance@opa-1.14.1 is named as established by sha256:bf5c8584ad8139984d34ff42698573b5b45b19eb3b13dd7a22e493245db07f8d, and that result reports 4084 of 4347 with 6 excluded for engine 'opa-1.14.1'; the name is not supported
opa-1.15.0: refused — opa-conformance@opa-1.15.0 is named as established by sha256:75bb363fc3044c4949675857c8c65028ed493fcde1e0946d1662c15aa3ac1bac, and that result reports 4083 of 4347 with 6 excluded for engine 'opa-1.15.0'; the name is not supported
opa-1.15.1: refused — opa-conformance@opa-1.15.1 is named as established by sha256:5e3de74ce243c1b95b3df0aafd061e813556a344cb1531de5f90268f7228c347, and that result reports 4083 of 4347 with 6 excluded for engine 'opa-1.15.1'; the name is not supported
opa-1.15.2: refused — opa-conformance@opa-1.15.2 is named as established by sha256:caea95c2c132bf5775f05722ddf7f95cd2f027c3854a20b14181cf8a56e4cf04, and that result reports 4083 of 4347 with 6 excluded for engine 'opa-1.15.2'; the name is not supported
opa-1.16.0: refused — opa-conformance@opa-1.16.0 is named as established by sha256:4a942cae97f2f5603d3b3673a0e879f4d3ecf10eff8a30fac2deea217b03c8de, and that result reports 4120 of 4347 with 6 excluded for engine 'opa-1.16.0'; the name is not supported
opa-1.16.1: refused — opa-conformance@opa-1.16.1 is named as established by sha256:5252ec24ece5e6fc46fec2f056f1c67b14fc9420c75a1cbf22aa48b1aaab44df, and that result reports 4120 of 4347 with 6 excluded for engine 'opa-1.16.1'; the name is not supported
opa-1.16.2: refused — opa-conformance@opa-1.16.2 is named as established by sha256:37eb5d8e24edd88d2976791ef1f031cb4a7245f2e69c2ecc374f5fdd71fae6db, and that result reports 4120 of 4347 with 6 excluded for engine 'opa-1.16.2'; the name is not supported
opa-1.17.0: refused — opa-conformance@opa-1.17.0 is named as established by sha256:9af47d7b3a918e1296b5b7f29fa42722fae1ec8604e6e913ad69cc1cb7dca530, and that result reports 4136 of 4347 with 6 excluded for engine 'opa-1.17.0'; the name is not supported
opa-1.17.1: refused — opa-conformance@opa-1.17.1 is named as established by sha256:b92ecb87470c8e8dc3a4d5bdaff899f85788249372e1ab40f03fc128139bb998, and that result reports 4136 of 4347 with 6 excluded for engine 'opa-1.17.1'; the name is not supported
opa-1.18.0: refused — opa-conformance@opa-1.18.0 is named as established by sha256:ff9704df36f85ade826b5caf5da08336cc4e313e7f2b588e18314c62195f80c1, and that result reports 4136 of 4347 with 6 excluded for engine 'opa-1.18.0'; the name is not supported
opa-1.18.1: refused — opa-conformance@opa-1.18.1 is named as established by sha256:b2651d53415dc1443d5aff998cfe96b1bc7fdc17760b90d298aafc20a94a1dcb, and that result reports 4136 of 4347 with 6 excluded for engine 'opa-1.18.1'; the name is not supported
opa-1.18.2: refused — opa-conformance@opa-1.18.2 is named as established by sha256:4d5daf465152f18d9efe2bc871e184bbd8bb2f1ba3ed5a4ab668838502c7be8a, and that result reports 4136 of 4347 with 6 excluded for engine 'opa-1.18.2'; the name is not supported
opa-1.19.0: refused — opa-conformance@opa-1.19.0 is named as established by sha256:a2e5c39758aeff564f3afe2155493eda9618d85122d919fe84c1043a66776925, and that result reports 4156 of 4347 with 6 excluded for engine 'opa-1.19.0'; the name is not supported
opa-1.19.1: refused — opa-conformance@opa-1.19.1 is named as established by sha256:5bb4fed23d6e48ab22ac120e0d8c005f48cff93bcc13b5b692f060cb02fc1d8f, and that result reports 4156 of 4347 with 6 excluded for engine 'opa-1.19.1'; the name is not supported
opa-1.2.0: refused — opa-conformance@opa-1.2.0 is named as established by sha256:e0c47561d44701c6fd8077cbd1ae88bcb1b91e219906bf5de4ead62e56236bbc, and that result reports 3768 of 4347 with 6 excluded for engine 'opa-1.2.0'; the name is not supported
opa-1.20.0: refused — opa-conformance@opa-1.20.0 is named as established by sha256:1d6d3d6a6798f1c525c53c20e419a00214a3a4fe5789c6272103c4ad23041a22, and that result reports 4301 of 4347 with 6 excluded for engine 'opa-1.20.0'; the name is not supported
opa-1.20.1: refused — opa-conformance@opa-1.20.1 is named as established by sha256:b00f50c0a0381ac8cf5c70ee9fe13c1788e0cc83f55a84feb60b3c88cca7cea6, and that result reports 4301 of 4347 with 6 excluded for engine 'opa-1.20.1'; the name is not supported
opa-1.20.2: refused — opa-conformance@opa-1.20.2 is named as established by sha256:bd4fb594a2c745b48ed33e467db1598be16aba38c56114ec3f4cbef3d178004e, and that result reports 4301 of 4347 with 6 excluded for engine 'opa-1.20.2'; the name is not supported
opa-1.21.0: accepted — under opa-conformance@opa-1.21.0, which the record names as established by a conformance run (4341 of 4347, 6 excluded and named: a base/virtual document conflict the opa binary's loader refuses at load and the library evaluates; mocks opa.runtime, which the harness answers with {} and the binary with its build information; uses test.sleep, a builtin the Go test harness registers and the opa binary does not have; opa-1.21.0.json, digest matches)
opa-1.21.1: accepted — under opa-conformance@opa-1.21.1, which the record names as established by a conformance run (4341 of 4347, 6 excluded and named: a base/virtual document conflict the opa binary's loader refuses at load and the library evaluates; mocks opa.runtime, which the harness answers with {} and the binary with its build information; uses test.sleep, a builtin the Go test harness registers and the opa binary does not have; opa-1.21.1.json, digest matches)
opa-1.21.2: accepted — under opa-conformance@opa-1.21.2, which the record names as established by a conformance run (4341 of 4347, 6 excluded and named: a base/virtual document conflict the opa binary's loader refuses at load and the library evaluates; mocks opa.runtime, which the harness answers with {} and the binary with its build information; uses test.sleep, a builtin the Go test harness registers and the opa binary does not have; opa-1.21.2.json, digest matches)
opa-1.21.3: accepted — under opa-conformance@opa-1.21.3, which the record names as established by a conformance run (4341 of 4347, 6 excluded and named: a base/virtual document conflict the opa binary's loader refuses at load and the library evaluates; mocks opa.runtime, which the harness answers with {} and the binary with its build information; uses test.sleep, a builtin the Go test harness registers and the opa binary does not have; opa-1.21.3.json, digest matches)
opa-1.21.4: accepted — under opa-conformance@opa-1.21.4, which the record names as established by a conformance run (4341 of 4347, 6 excluded and named: a base/virtual document conflict the opa binary's loader refuses at load and the library evaluates; mocks opa.runtime, which the harness answers with {} and the binary with its build information; uses test.sleep, a builtin the Go test harness registers and the opa binary does not have; opa-1.21.4.json, digest matches)
opa-1.22.0: refused — opa-conformance@opa-1.22.0 is named as established by sha256:d6191649265409ad3e3db51715d94596e7ae4b0a31026037bafa178337ff0546, and that result reports 4287 of 4347 with 6 excluded for engine 'opa-1.22.0'; the name is not supported
opa-1.3.0: refused — opa-conformance@opa-1.3.0 is named as established by sha256:aab31bdf2436a2cd4f2f6d2bbd3d6e43e87f196a4507053f18bbadb881b0c428, and that result reports 3768 of 4347 with 6 excluded for engine 'opa-1.3.0'; the name is not supported
opa-1.4.0: refused — opa-conformance@opa-1.4.0 is named as established by sha256:68f55b9370ef06593106a940bffd3cdae280f1e20b4db14912fd1114b244131a, and that result reports 3768 of 4347 with 6 excluded for engine 'opa-1.4.0'; the name is not supported
opa-1.4.1: refused — opa-conformance@opa-1.4.1 is named as established by sha256:732d75111ee44c86abd31e7b2ea4849246987af907af305bb8571f2cd6df97d9, and that result reports 3768 of 4347 with 6 excluded for engine 'opa-1.4.1'; the name is not supported
opa-1.4.2: refused — opa-conformance@opa-1.4.2 is named as established by sha256:7061e85508e8b8be616fbf1757f1ba8fe6862b4525877d62348dbf9837bbb1ad, and that result reports 3768 of 4347 with 6 excluded for engine 'opa-1.4.2'; the name is not supported
opa-1.5.0: refused — opa-conformance@opa-1.5.0 is named as established by sha256:c9281b673d995f07482f0979ef1ada364f85c05a19f2e8b44ec131336983349c, and that result reports 3769 of 4347 with 6 excluded for engine 'opa-1.5.0'; the name is not supported
opa-1.5.1: refused — opa-conformance@opa-1.5.1 is named as established by sha256:f3a4322da22dab9ee326ede696270e4067efe328dce381e6796d0416bf647746, and that result reports 3770 of 4347 with 6 excluded for engine 'opa-1.5.1'; the name is not supported
opa-1.6.0: refused — opa-conformance@opa-1.6.0 is named as established by sha256:7a9f6e7f84f3f5f939de2f61becc74fc8bd5d1e1bdf2362f6d0bfd975ed3aae6, and that result reports 3952 of 4347 with 6 excluded for engine 'opa-1.6.0'; the name is not supported
opa-1.7.0: refused — opa-conformance@opa-1.7.0 is named as established by sha256:39e2dbb671dd83f39012c8584dbc0a48bb68c2e5633ec09fa8d02ce6d0debd0f, and that result reports 3952 of 4347 with 6 excluded for engine 'opa-1.7.0'; the name is not supported
opa-1.7.1: refused — opa-conformance@opa-1.7.1 is named as established by sha256:43f3ff905e28fedb2e29595be80834c91f23e990d44da8cd2d6675598a677321, and that result reports 3952 of 4347 with 6 excluded for engine 'opa-1.7.1'; the name is not supported
opa-1.8.0: refused — opa-conformance@opa-1.8.0 is named as established by sha256:a22d7b88f68037896ec15fbbebeda436e5252eb61deeff19615a80c43c676e04, and that result reports 3970 of 4347 with 6 excluded for engine 'opa-1.8.0'; the name is not supported
opa-1.9.0: refused — opa-conformance@opa-1.9.0 is named as established by sha256:e74c446263ce6185054f5662cc2385998385f13a087891733100ce4278a29b0f, and that result reports 3972 of 4347 with 6 excluded for engine 'opa-1.9.0'; the name is not supported
[exit 0]
```

## 6. Is the engine's explanation a deterministic reason?

```
$ python3 examples/opa/explain_stability.py $OPA_BIN <opa 1.0.0> <opa 0.70.0>
opa 1.21.3: raw explanation over 5 runs -> differ; reduced (Op, rule head) trace digests ['28e7dad4c95b', '28e7dad4c95b', '28e7dad4c95b', '28e7dad4c95b', '28e7dad4c95b'] -> identical; rule heads named ['action', 'allow', 'ctx', 'decision', 'forbid', 'permit', 'resource']; coverage reports 32 covered and 30 uncovered source ranges, no rule ids
opa 1.0.0: raw explanation over 5 runs -> differ; reduced (Op, rule head) trace digests ['28e7dad4c95b', '28e7dad4c95b', '28e7dad4c95b', '28e7dad4c95b', '28e7dad4c95b'] -> identical; rule heads named ['action', 'allow', 'ctx', 'decision', 'forbid', 'permit', 'resource']; coverage reports 13 covered and 16 uncovered source ranges, no rule ids
opa 0.70.0: raw explanation over 5 runs -> differ; reduced (Op, rule head) trace digests ['28e7dad4c95b', '28e7dad4c95b', '28e7dad4c95b', '28e7dad4c95b', '28e7dad4c95b'] -> identical; rule heads named ['action', 'allow', 'ctx', 'decision', 'forbid', 'permit', 'resource']; coverage reports 13 covered and 16 uncovered source ranges, no rule ids
[exit 0]
```

