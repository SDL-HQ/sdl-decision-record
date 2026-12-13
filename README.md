# sdl-decision-record

A signed, hash-chained, recomputable record of what a deterministic decision
procedure decided, verifiable offline by someone who does not trust the
producer. Start with `EVALUATING.md`, then `SPEC.md`. What such a record cannot
say about itself, and what it leaks about the policy it ran under, are in
`SPEC.md` §13–14.

Python 3.10 or newer; `python3 --version` says which you have. The `python3`
that comes with macOS can be older, and `pip` then finds no `pytest` to
install.

```
python3 -m pip install cryptography        # the verifier's only dependency
bash examples/run.sh                        # emit records, verify them, show refusals, streams, receipts, a witness, a truncation
python3 -m dr.verify examples/out/ratelimit-production --registry examples/keys/registry.json --replay emitters.ratelimit
python3 -m pip install pytest && python3 -m pytest -q
python3 tools/mutate.py                     # regenerate tests/MUTATIONS.md (the whole suite once per row: hours)
```

**What reproduces.** Every capture and result here is written by a command,
and re-running the command reproduces it byte for byte, given the engines and
corpora the script names at its top. Two things are stated rather than left to
be found. Wall-clock measurements differ on every run: a result file's
`seconds` and `generated_utc` fields record how long a run took and when, and
are not part of what reproduces. And `experiments/spec_sufficiency/` cannot be
re-run, by construction: its verifier pins the digest of the `SPEC.md` it was
written from, and its `RESULTS.md` says why.

## Errata

Two defects in every tree published before this one are fixed in this one, and one thing about the first is still open. Who each reaches, what to check and what is still open are in [`ERRATA.md`](ERRATA.md).

**A record's Cedar policy could end the reader's replay before it reported anything.** `cedarpy` is the Cedar engine as a library, and the Cedar deciders and tools called it inside the process that was reading the record. A policy with several hundred nested parentheses overruns the engine's stack, and the process ends with a segmentation fault. With a signed record that retains such a policy, `python3 -m dr.verify <record> --registry <registry> --replay emitters.cedar`, `python3 tools/rederive.py <record>` and `python3 tools/corpus_coverage.py <record> --corpus <file>` exited with code 139 and printed nothing, where a decider that cannot finish is to read as `replay` unknown. `python3 -m dr.verify <record> --registry <registry>` without `--replay` does not load the engine: it was not affected, and it printed ESTABLISHED for that record as it would for any record whose signature, chain and retained files hold. No tool printed a verdict it should not have. The tools that would have decided the policy again printed none.

**Re-derivation could count a reason that named the wrong policy as a difference of naming.** `tools/rederive.py` allows for two ways a reason can name the same policies differently from the engine: in another order, and by a policy's `@id` annotation where the engine names the policy by its position. A row that differs only in those ways is counted `reason unknown (vocabulary)` and does not change the tool's exit status. The tool worked out which annotation belonged to which position by numbering the lines that begin `@id(` from `policy0`, which is the engine's numbering only when every policy carries an annotation. With an unannotated policy first and a second policy annotated `@id("x")` that did not apply, a row whose reason was `x` named a policy that did not determine the decision. The tool paired `x` with `policy0`, counted the row as a difference of naming, and exited 0. The decision itself was right, the tool's count for the row said `reason unknown (vocabulary)` and not agreement, and `python3 -m dr.verify <record> --registry <registry> --replay emitters.cedar` failed the same record.

Ten defects in the tree published on 21 November 2026 are fixed in this one. Who each reaches, what to check and what is still open are in [`ERRATA.md`](ERRATA.md).

**A link in a record's directory was followed out of it.** If a file a record names was a link, the tools read whatever the link led to. With a retained file that was a link, `python3 -m dr.verify <record>` printed the sha256 of the file it led to when the recorded digest differed, and reported `retained` as established when it matched. With the ledger as a link it re-derived the chain from the file elsewhere. In both cases the verdict could be ESTABLISHED for a record whose files were not in its directory. `tools/rederive.py`, `tools/verify_arrival.py` and `tools/check_canonical_identity.py` followed a linked ledger the same way.

**A file name or a policy string could print lines of its own.** A retained file's name was printed as it stood. A name holding line breaks could add lines to the verifier's text output, including one reading `VERDICT: ESTABLISHED`. The exit code and the `--json` verdict were not affected: in the case run, the real verdict was FAILED with exit code 2, and the text held two lines starting `VERDICT`. `tools/rederive.py --steps` printed a Cedar policy's `canonicalise` string the same way, and there the exit code was 0.

**Replaying or re-deriving a conformance record read files wherever its policy pointed.** A conformance record's retained policy names where its corpus is and which files in it were used. The deciders `emitters/cedar_conformance.py` and `emitters/opa_conformance.py`, under `--replay`, and `tools/rederive.py` took the location from the policy as written. With the location a proper one, the Cedar decider still took each file name as written: an absolute path, or a name that climbs out with `..`. Each named file was read whole and digested, and the output said whether its digest matched the one the policy gave. A policy naming a device made the tool read until memory ran out, and one naming a named pipe made `python3 -m dr.verify --replay` wait without end.

**Several tools could wait, run out of memory, or report their own fault as a result.** `tools/rederive.py` and `tools/verify_arrival.py` waited without end on a record whose `record.json` was a named pipe. `tools/rederive.py` and `tools/corpus_coverage.py` waited on a ledger that was a named pipe, and read until memory ran out on a ledger that was a link to a device. `python3 -m dr.witness` waited on a record that was a named pipe, and `python3 -m dr.verify` waited when the file given to `--conformance-evidence` was one. For a named pipe or a device as the record or the ledger, `python3 -m dr.verify` refused at once.

**Conformance evidence the verifier could not use was reported as not supplied.** `--conformance-evidence <file>` is how a reader checks a version that a record names as established. When the file did not exist, was not JSON, or was a result other than the one the record names, the verifier behaved as if no file had been given: it accepted the name on the producer's word and printed "not supplied". In the case run, the right file gave NOT ESTABLISHED, exit code 1, and the same command with two letters of the file name swapped gave ESTABLISHED, exit code 0.

**Merging engine results wrote a file wherever a results file said.** `tools/cedar_engine_drift.py merge` builds a file's path from the engine name inside each results file it is given. A results file whose engine name was a path made it write a file at that path, replacing one that was there.

**A record given as the prior was used without checking that it was the predecessor.** `tools/verify_arrival.py --prior-run <directory>` extends the range that `arrivals_accounted` judges back to the last arrival the prior record's rows name. It took that from whatever directory it was given. It did not check that the record there was the one this record names as its predecessor, or that the ledger beside it was the one that record signs. In the case run, a record that decided arrivals 2, 4 and 5 and left 3 out gave FAILED, exit code 2, without `--prior-run`. With `--prior-run` naming another record, whose rows name arrival 3, the range became "between 4 and 5" and the same record gave ESTABLISHED, exit code 0.

**An inputs file the record does not cover was used as proof of what arrived.** When a record's rows carry keyed digests, `tools/verify_arrival.py` recomputes the digest an attester signed from the input in `inputs.jsonl`. It took whatever that file held. It did not check that an input there was the one its row's digest is over, or that the record retains the file. In the case run, a keyed record that retains no inputs, whose three rows decided inputs that had not arrived, was given with an `inputs.jsonl` beside it holding the three inputs the attester had signed, and with the attester's log. `arrival` read OK and the verdict was ESTABLISHED, exit code 0. The same output carried a note that `inputs.jsonl` is a file the record does not name.

**Re-derivation reported on a retained policy the rows do not name.** `tools/rederive.py` and `tools/corpus_coverage.py` read a record's retained policy and inputs after checking them against the record's digests of those files. They did not check them against the rows. Each row carries the digest of the policy it was decided under and of its input, and a record can retain a policy that no row names. In the case run, the Cedar record committed here, with one member added to its policy and the record re-signed, gave "outcome agree 40 / 40", exit code 0, from `tools/rederive.py`. `python3 -m dr.verify` gave FAILED, exit code 2, for the same record, on `retained`.

**Rows that name a policy the record does not retain were replayed under the one it does.** A record lists the digest of every policy its rows were decided under, each row carries the digest of its own, and a record retains one `policy.json`. The verifier compares that file with the rows when they carry one policy digest. When they carried more it compared nothing, printed "policy matches the rows", and `--replay` re-decided every row under the one policy. In the case run, the Cedar record committed here, with twenty of its forty rows re-chained to name a policy that is not retained and the record re-signed, gave `retained` OK, `replay` OK "reproduced every outcome and reason", and VERDICT: ESTABLISHED, exit code 0. `tools/rederive.py` gave "outcome agree 40 / 40", exit code 0, for the same record. The outcomes are reproduced, under a policy twenty of the rows do not name, which shows nothing about those twenty.

Three defects in the trees published on 1 and 2 November 2026 are fixed in this one. Who each reaches, what to check and what is still open are in [`ERRATA.md`](ERRATA.md).

**Replaying an OPA record could write a file on the reader's machine.** From the first public tree until this one, replaying an OPA record could write a file on the machine of whoever replayed it. `python3 -m dr.verify <record> --replay emitters.opa` builds the decider from the policy the record retains, and the decider wrote each file of that policy's bundle to a path made from the file's name. A name that was an absolute path, or began `..`, was written where it pointed, with the text the policy gave, replacing a file already there, and the record still verified ESTABLISHED.

**A revoked decider or attester key could be honoured for a document it signed after revocation.** From the first public tree until this one, the holder of a revoked decider or attester key could sign a new document and have it honoured, by setting its `payload_hash` field to that of an older document the registry still trusted. A registry can revoke a key and keep trusting named documents it signed, by listing each one's hash under `trusted_after_revocation`, and three places asked the registry about the hash a document stated without first computing it. This reaches only a registry that revokes a key and lists at least one hash for it.

**The re-derivation tool could report on rows the record does not cover.** From the first public tree until this one, `tools/rederive.py` could report full agreement about rows the record does not cover. It read the ledger, the policy and the inputs as `decisions.jsonl`, `policy.json` and `inputs.jsonl`, by those names, and compared none of them with the record, which names its own ledger file. Only whoever holds a record's signing key can make a record this reaches, and the verifier's own verdict was not affected.

## What is here

Every entry at the top of the repository, what it is, and whether you need it.

| entry | what it is | do you need it |
|---|---|---|
| `EVALUATING.md` | what you may do with this, what to run first, and what the evidence does not establish | yes: start here |
| `SPEC.md` | the format: rows, chain, record, profiles, keys, the verification states and the assurance levels, and what a record cannot establish about itself | yes |
| `SEAMS.md` | the JSON parser disagreements the format refuses or pins, class by class, with the one that is still open | if you write a reader or an emitter |
| `ERRATA.md` | defects found in a published tree: what was wrong, who it reaches, what to check and what is still open | yes, if you used a tree before this one |
| `dr/` | the verifier and the writer: `verify.py` checks a record, `emit.py` writes one, `attest.py` is the decider's signature over each decision (SPEC §15) | yes: this is what you run |
| `tools/` | the attester, `arrive.py`, and its verifier, `verify_arrival.py`: the party other than the producer that A4 rests on (SPEC §16). `truncate.py` deletes decisions and re-signs, and the record still verifies (SPEC §13). `rederive.py` re-derives decisions without the producer's code. The rest fetch pinned corpora, measure engine drift, build the conformance handoff, check corpus coverage, and generate `tests/MUTATIONS.md` and the exit-code table below | yes for the attester; the rest to reproduce results |
| `emitters/` | eight example deciders. `toolgate`, `ratelimit` and `classrouter`, none of them text-matching; `cedar`, a decision over a privileged call under Cedar, with `cedar_conformance` for Cedar's own corpus (`pip install cedarpy`) and `cedar_lean` for cedar-spec's Lean engine (`CEDAR_LEAN_CLI`); `opa`, the same decision under Rego, with `opa_conformance` for OPA's test corpus (an `opa` binary in `OPA_BIN`, `pip install pyyaml`) | to run the examples, or as models for your own |
| `examples/` | keys, data, the scripts and their captured output. `run.sh` → `TRANSCRIPT.md` is the core example. `acceptance/` is how to refuse a record: one record, fourteen things done to it, the verdict on each (`run.sh` → `ACCEPTANCE.md`). `cedar/` and `opa/` are the execution-time example under each engine, their conformance corpora as records, and the same records under several engine releases. `scope/` is an agent's calls decided under its rules of engagement, kept as a Cedar project keeps its files, and its `README.md` takes the same steps on a Cedar project of your own. `consume.py` is a consumer that sets its own threshold over the per-property states | yes: `acceptance/` first |
| `experiments/` | the evidence behind the release's two findings. `rederivability/`: five forged records and which check catches which; F5, the one nothing catches; and the same forgeries rebuilt with an attester, where F5 fails (`forge.py`, `measure.py` → `RESULTS.md`, `ladder.py` → `LADDER.md`). `spec_sufficiency/`: a verifier written from `SPEC.md` alone and scored against the conformance corpus | to check the findings |
| `conformance/verifier/` | the handoff for a second verifier: every committed record and thirty-two deliberate alterations of them, each with the states this verifier reports, a `HANDOFF.md` for an implementer who gets `SPEC.md` and nothing else, and `score.py` | if you write a verifier |
| `tests/` | the suite, and `MUTATIONS.md`: each behaviour the tests hold, broken on purpose, and which tests fail | to check that the claims hold |
| `docs/` | one technical report: building the OPA decider from the specification's description of other grammars, and what the description left out | optional |
| `vendor/` | Cedar's hand-written integration tests, third-party, under their own licence; the Cedar examples read them | no |
| `LICENSE`, `LICENSES/`, `NOTICE` | the licences, and which one covers which file | yes, before you use anything |
| `pyproject.toml` | package metadata | no |
| `.github/` | the publication check this repository runs on every change | no |
| `.gitignore` | keeps generated and fetched files out of the tree | no |

The keys under `examples/keys/` are for the example only and are committed on
purpose. Anything signed with them proves nothing about anyone.

## Licence

The terms are in `LICENSE`, and `NOTICE` says who holds the copyright and
what in here is somebody else's. The licence is not named here on purpose:
a second copy of it in prose is a second copy that can disagree.

Third-party material keeps its own. Cedar's integration tests are vendored
under `vendor/cedar-integration-tests/` with their `LICENSE` and `NOTICE`;
Cedar's generated corpus and OPA's test corpus are fetched by digest rather
than vendored (`tools/fetch_cedar_drt.py`, `tools/fetch_opa_testdata.py`).

<!-- BEGIN GENERATED: exit codes -->

`dr.verify` exits with one of four codes, from `dr/verify.py`; SPEC §9 defines the fold:

| exit | verdict | meaning |
|---|---|---|
| 0 | ESTABLISHED | every applicable property established; none failed, none unknown |
| 1 | NOT ESTABLISHED | none failed, but something is unknown -- including a core property nobody judged. **Unknown is not a pass.** This is the common case for a record verified without its decider, receipts or a witness |
| 2 | FAILED | an applicable property failed: a claim the record makes is contradicted by its rows or files |
| 3 | unreadable | nothing was judged: the directory or `record.json` could not be read, or the verifier itself failed (standard error says which). A fault in the verifier exits here, not with a verdict's code, except where it raises the same kind of exception a malformed file raises, at a place guarded for that file: while a supplied file is read, or inside the witness and receipt checks, which run under the guard for their file; there the file is reported as the cause (`SPEC.md` §9) |

A consumer decides its own threshold over the per-property states (`--json`); see `examples/consume.py`.

<!-- END GENERATED: exit codes -->
