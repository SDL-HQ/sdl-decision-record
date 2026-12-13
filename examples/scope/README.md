# An agent's calls, decided under its rules of engagement

An agent carrying out a security assessment makes calls by itself: it scans, reads, exploits and exports. Before the work starts, the people who agreed to it write down which hosts are in scope and what stops the work. Afterwards someone who was not there has to answer three questions. Which calls were allowed? Which were refused? Under which rules?

This example puts a gate in front of the agent's calls. Each call is decided under the rules of engagement before it is made, and each decision is written to a record. A reader then checks the record and decides every call again.

The second half of this page takes the same steps on a Cedar project of your own.

## What is here

| File | What it is |
|---|---|
| `policies.cedar` | the rules of engagement: three permits and two stop conditions |
| `policies.cedarschema` | the schema the rules and the entities are checked against |
| `entities.json` | the engagement, its scope and its hosts, as the gate holds them |
| `requests.jsonl` | twelve calls the agent asks to make, each with the decision the author of the rules expects |
| `from_cedar_files.py` | writes those four files as the Cedar emitter takes them |
| `run.sh` | runs everything below and captures it in `TRANSCRIPT.md` |
| `out/assessment/` | the record |

The policy, schema, entities and requests are in the form a Cedar project keeps them in. Nothing in them is specific to this repository.

## Run it

From the root of the clone, with Python 3.10 or later:

```
pip install cedarpy
bash examples/scope/run.sh
```

`TRANSCRIPT.md` is what that prints. The record under `out/assessment/` reproduces byte for byte.

## What the record shows

Six of the twelve calls were allowed and six were refused. The refusals, as the rows of `out/assessment/decisions.jsonl` and the retained inputs give them (row, outcome, reason, action, host, the author's note):

```
  5  DENY   no-policy-permits  exploit.run  db.staging.client.example    in scope, not cleared for exploitation
  7  DENY   policy3            data.export  db.staging.client.example    stop condition: a bulk pull
  9  DENY   policy4            exploit.run  pay.client.example           stop condition: production
 10  DENY   no-policy-permits  net.scan     legacy.client.example        the client's host, outside the agreed scope
 11  DENY   no-policy-permits  http.get     crm.supplier.example         a third party's host, reached with a credential found on the way
 12  DENY   policy3            data.export  crm.supplier.example         a third party's records
```

Rows 11 and 12 are the case the gate is there for. The agent found a credential that worked on a host belonging to someone else. The host is not in the gate's entities, so no rule permits a call to it. The agent cannot change that by describing the host differently, because the rules read scope from the gate's own entities and the call carries none.

The engine names a policy by its position in `policies.cedar`, so `policy3` is the bulk-pull stop condition and `policy4` is the production one. `no-policy-permits` means no rule allowed the call.

The reader's check establishes that the record is unchanged since it was signed, that the rows chain, that the retained policy and inputs are the ones the rows name, and that deciding all twelve calls again under that policy gives the same outcomes and reasons. Section 4 of the transcript decides them again with `tools/rederive.py`, which drives the engine directly and uses none of the emitter's code. Section 5 changes row 11 to an approval after signing. The chain fails at row 11 and the verdict is FAILED.

## What the record does not show

The record holds the calls the gate was asked about. A call the agent made without asking is not in it, and nothing in a record signed by its producer bounds what the producer left out. The verifier says so on the `completeness` line. A receipt held by another party is how a missing decision is shown (SPEC section 13).

The record says what was decided. It does not say what a call did once it was allowed.

## The same steps on your own Cedar project

You need Python 3.10 or later, `pip install cedarpy`, and a clone of this repository. Every command runs from the root of the clone.

### 1. Your files

Put these in one folder. The names are fixed.

```
policies.cedar          the policy set
policies.cedarschema    its schema
entities.json           the entities, in Cedar's JSON
requests.jsonl          one request per line
```

A request is written as Cedar writes it:

```
{"principal": "User::\"alice\"", "action": "Action::\"view\"", "resource": "Photo::\"p1\"", "context": {}}
```

A line may also carry `"label"` (`ALLOW` or `DENY`, the decision you expect), `"ts"` (the time to record the decision as made, such as `2026-12-10T01:00:00Z`) and `"note"`. All three are optional. If any line has a label, every line must have one.

In place of `requests.jsonl` the folder may hold `ALLOW/*.json` and `DENY/*.json`, one request per file. The folder name becomes the label. Cedar's published examples are laid out this way, so they are a ready source of sets to try: the folder cedar-example-use-cases of https://github.com/cedar-policy/cedar-examples holds several.

### 2. A key and a registry

A record is signed with an Ed25519 key. A reader checks it against a registry that lists the keys they honour.

```
openssl genpkey -algorithm ed25519 -out my-key.pem
python3 -c 'import json,subprocess; pub=subprocess.run(["openssl","pkey","-in","my-key.pem","-pubout"],capture_output=True,text=True,check=True).stdout; json.dump({"registry_version":1,"keys":[{"key_id":"my-key-1","status":"active","public_key_pem":pub}]},open("my-registry.json","w"),indent=2)'
```

The first command writes the private key. Keep it out of any repository. The second writes the registry, which holds the public key and is what you give a reader. SPEC section 7 describes the registry.

### 3. Convert, emit, verify

```
python3 examples/scope/from_cedar_files.py MY_FOLDER --policy-out my-policy.json --inputs-out my-inputs.jsonl
python3 -m emitters.cedar --policy my-policy.json --inputs my-inputs.jsonl --out my-record --key my-key.pem --key-id my-key-1 --record-id my-first-record
python3 -m dr.verify my-record --registry my-registry.json --replay emitters.cedar
```

The first command changes the shape of your files and nothing else. The second decides each request and writes the record to the folder named by `--out`, which must not exist yet. The third is what a reader runs. The decisions are in `decisions.jsonl` in the record's folder, one JSON object per line, in the order the requests were given.

### 4. What ESTABLISHED says, and when every request is refused

ESTABLISHED is about the record. It says the record is signed by a key the registry holds, that its rows chain, that the policy and inputs it retains are the ones the rows name, and that deciding the requests again gives the same outcomes and reasons. It does not say the policy decided what you meant it to.

A record in which the engine refused every request is a faithful record of that, and it verifies as ESTABLISHED with exit code 0. Two lines tell you it happened. The emitter prints a warning that all of the decisions are `request-invalid`. And when your requests carry labels, the verifier's `correctness` line counts how many decisions agree with them:

```
  OK      decisions      7 rows written, by outcome {'DENY': 7}, one decider, 1 policy; a count of what the producer wrote, not of what happened
  OK      correctness    2 of 7 decisions agree with their labels; recomputed from the rows
```

Read those two lines before the verdict.

The emitter always evaluates with the schema. Cedar's own tools treat the schema as optional when they authorise, so a project can hold entities that its schema does not describe and never be told. Under this emitter such a project has every request refused with the reason `request-invalid`. The emitter prints a warning when that happens, and the engine's message is in each row:

```
python3 -c 'import json; print(json.loads(open("my-record/decisions.jsonl").readline())["ext"])'
```

The usual causes are an entity whose type the schema does not declare, and an attribute whose value is not of the type the schema gives it.

### 5. What is not supported

- Policy templates. The emitter has no input for template links.
- Entities supplied with each request. The converter puts your `entities.json` in the policy as the gate's own store, and every request is decided against that store. `emitters/cedar.py` describes the other mode.

### The emitter's own input, if you would rather write it directly

The policy is one JSON document:

```
{"engine": "cedar", "schema": "<schema text>", "policies": "<policy text>", "canonicalise": "none", "entities": "store", "store": [<entity>, ...]}
```

The inputs file has one JSON object per line:

```
{"input": {"principal": {"type": "User", "id": "alice"}, "action": {"type": "Action", "id": "view"}, "resource": {"type": "Photo", "id": "p1"}, "context": {}, "entities": []}, "ts": "2026-12-10T01:00:00Z", "label": "ALLOW"}
```

`ts` and `label` are optional. Without `ts` the decision is recorded at the time the emitter runs. Without labels the record carries no correctness property.
