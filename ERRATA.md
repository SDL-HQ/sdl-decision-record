# Errata

Defects found in a published tree of this repository. Each entry says what was
wrong, who it reaches, what to check, what changed and what is still open. A
tree is named by the hash `git rev-parse 'HEAD^{tree}'` prints in a clone.

## 12 December 2026: two defects in every tree published before this one

**Trees that have them:** `eccb8b68ebf54d043b2dc2bb8b816f8cc5463738`, public
from 1 November 2026; `00293fec016261ccfe3d0966b6244cf9c99daf70`, from
2 November; `98977466cb970471592c5fa4e2f53d287ad207f8`, from 21 November; and
`5cce4593798ec8d1b6995b9494a296bd6dba47c3`, from 5 December. Each was run on
the last two. The first two have the same lines of code and were not run.
**Fixed** in the tree that first carries these entries, except for what is
under "What remains" in the first.

Every statement of fact below was run, except where it says something is not
known or was not run.

### 1. A record's Cedar policy could end the reader's replay before it reported anything

`cedarpy` is the Cedar engine as a library, and the Cedar deciders and tools called it inside the process that was reading the record. A policy with several hundred nested parentheses overruns the engine's stack, and the process ends with a segmentation fault. With a signed record that retains such a policy, `python3 -m dr.verify <record> --registry <registry> --replay emitters.cedar`, `python3 tools/rederive.py <record>` and `python3 tools/corpus_coverage.py <record> --corpus <file>` exited with code 139 and printed nothing, where a decider that cannot finish is to read as `replay` unknown. `python3 -m dr.verify <record> --registry <registry>` without `--replay` does not load the engine: it was not affected, and it printed ESTABLISHED for that record as it would for any record whose signature, chain and retained files hold. No tool printed a verdict it should not have. The tools that would have decided the policy again printed none.

The same thing reached a producer. `emitters.cedar` can take a request's
entities from the caller. With an ordinary policy, one request whose entities
formed a chain of parents 10,000 long ended `python3 -m emitters.cedar`. A gate
built on that emitter could be ended by one request.

The depth at which the engine ends depends on the stack a machine gives a
process. On the machine these were run on, the smallest depth of nested
parentheses that ended it was 657 under `cedarpy 4.12.2` and 703 under
`cedarpy 4.8.7`. `if ... then ... else` nested 10,000 deep ended it too. The
OPA deciders were not affected: they start their engine as a separate program
under a time limit, and the Cedar ones ran under no limit.

**Who this reaches.** Anyone who replayed or re-derived a Cedar record they
did not produce, and anyone who ran `emitters.cedar` or
`emitters.cedar_conformance` on requests or policies from someone else.

**What to check.** If one of those commands ended with `Segmentation fault`,
`Killed` or no output, it checked nothing: it did not establish the record and
it did not fail it. Run it again on this tree. The Cedar policy documents committed in
this repository nest brackets no more than two deep.

**What changed.** The Cedar engine is called in a child process, under the
limit the OPA deciders already ran under (`$DECIDER_ENGINE_TIMEOUT`, 60 seconds
without it). A child that ends, or is stopped at the limit, is never a
decision. On the record above, `python3 -m dr.verify <record> --registry <registry>
--replay emitters.cedar` now prints `replay` UNKNOWN with the reason, VERDICT: NOT
ESTABLISHED, and exits 1. `tools/rederive.py` reports a record it does not
drive and exits 2. `tools/corpus_coverage.py` reports `unknown` and exits 2. An
emitter refuses in one line, exits 2 and signs nothing. Only what the engine
itself raises about a request is still the outcome DENY with the reason
`request-invalid`.

**How it is held.** The transport is tested with a stand-in engine that ends,
stalls and raises on request, because the real engine's breaking point moves
with the machine. One test fails if any decider or reader tool calls the Cedar
binding in its own process. The record above is a test, with the one assertion
that holds on every machine: the tool prints a verdict and is not ended. Each
guard has a row in `tests/MUTATIONS.md`.

**How it was found.** On 10 December 2026, by SDL, on noticing that the limit
every engine call was said to run under was used by the OPA deciders and not
by the Cedar ones, and then building a record to see what that meant.

**What is not known.** Whether any such record or request was ever made by
anyone. SDL has not seen one. Whether the engine ending this way can be made
to do anything other than end its process: nothing beyond the process ending
was tried. Whether other shapes of policy, schema or entities end it: the ones
above are the ones that were found, and the search was short.

**What remains.** Memory is not bounded. The time limit applies to the child
and no memory limit does. With entities from the caller, on this tree, a chain
of parents 3,000 long was decided in 4 seconds, 5,000 in 13 seconds and 7,000
in 17 seconds, and by then the child had taken 4.7 GB. The reader's process
survives that and the machine may not. Until this tree has a limit of its own,
replay Cedar records from a source you do not trust under a limit of yours.
With `ulimit -v 2000000` set in the shell, the chain of 7,000 was refused in 6
seconds with exit code 2, and an ordinary record verified and replayed as
before. The Lean engine (`emitters.cedar_lean`) was not tried. None of this
was run on macOS.

### 2. Re-derivation could count a reason that named the wrong policy as a difference of naming

`tools/rederive.py` allows for two ways a reason can name the same policies differently from the engine: in another order, and by a policy's `@id` annotation where the engine names the policy by its position. A row that differs only in those ways is counted `reason unknown (vocabulary)` and does not change the tool's exit status. The tool worked out which annotation belonged to which position by numbering the lines that begin `@id(` from `policy0`, which is the engine's numbering only when every policy carries an annotation. With an unannotated policy first and a second policy annotated `@id("x")` that did not apply, a row whose reason was `x` named a policy that did not determine the decision. The tool paired `x` with `policy0`, counted the row as a difference of naming, and exited 0. The decision itself was right, the tool's count for the row said `reason unknown (vocabulary)` and not agreement, and `python3 -m dr.verify <record> --registry <registry> --replay emitters.cedar` failed the same record.

In the tree of 5 December the tool's description gives exit status 0 as "the
re-derivation agrees". The three earlier trees return 0 on the same condition
and do not say what it means. No tree says that status 0 means the reasons are
equal to the engine's.

The pairing erred the other way too. With a policy that did not apply first and
a second policy annotated `@id("x")` that did, a row whose reason was `x` named
the right policy by its annotation, and the tool counted it `reason differ` and
exited 1.

**Who this reaches.** Anyone who ran `tools/rederive.py` on a Cedar record from
a producer other than this repository's emitters, where the record's policy
had some policies annotated with `@id` and some not, and who took exit status 0
without reading the counts.

**What to check.** A run that printed a `reason unknown (vocabulary)` count
above 0 is the one to look at again. Run the tool from this tree on that
record, or run replay, which compares each reason exactly. No emitter in any
published tree writes a reason by annotation or out of order: each writes the
engine's own names, sorted. Every Cedar record committed in this repository
has its reasons in that form.

**What changed.** The pairing is taken from the engine's own reading of the
policy text, so an annotation stands for the policy that carries it and for no
other, whether or not every policy is annotated. Where annotations cannot
stand in for positions, because two policies carry one annotation or an
annotation is itself a name the engine gives a policy, none is paired. The
first case above is now counted `reason differ` and the tool exits 1. The
second is counted `reason unknown (vocabulary)`. What the tool allows for is
unchanged: the same names in another order, and a policy named by its own
annotation, are still counted `reason unknown (vocabulary)`, and a record
with only such differences still exits 0. `SEAMS.md` row 11 says what that
status does and does not establish.

**How it is held.** Tests hold the tiers case by case, and hold both tools to
what `SEAMS.md` row 11 says of them, with the engine's own reason as the
control. One test holds every committed Cedar record to reasons in the
engine's names, sorted. Each guard has a row in `tests/MUTATIONS.md`.

**How it was found.** On 12 December 2026, by SDL. A review of this tree
before release reported that replay and re-derivation answer differently about
a reason written in another order. Checking each statement of that report
against the code before writing it down found the pairing.

**What is not known.** Whether any such record was ever made by anyone. SDL
has not seen one. It was run under `cedarpy 4.12.2` only.

## 1 December 2026: ten defects in the tree of 21 November

**Trees that have them:** `98977466cb970471592c5fa4e2f53d287ad207f8`, public from
21 November 2026. The trees of 1 and 2 November were not run for these.
**Fixed** in the tree that first carries this entry.

Every statement of fact below was run on that tree, except where it says
something is not known or was not run.

### 1. A link in a record's directory was followed out of it

If a file a record names was a link, the tools read whatever the link led to. With a retained file that was a link, `python3 -m dr.verify <record>` printed the sha256 of the file it led to when the recorded digest differed, and reported `retained` as established when it matched. With the ledger as a link it re-derived the chain from the file elsewhere. In both cases the verdict could be ESTABLISHED for a record whose files were not in its directory. `tools/rederive.py`, `tools/verify_arrival.py` and `tools/check_canonical_identity.py` followed a linked ledger the same way.

Two scripts that change a record went further. `tools/truncate.py` copied
the bytes of the file a linked ledger led to into its output, signed the
result, and reported success. `examples/acceptance/forge.py tamper-row`
rewrote the file the link led to, outside the directory.

**Who this reaches.** Anyone who ran these tools on a record they did not
produce, where the directory they were given held a link.

**What to check.** This prints anything in a record's directory that is
neither a regular file nor a directory:

```
find <record> ! -type f ! -type d
```

No output means nothing was followed. No record committed in this repository
holds a link.

### 2. A file name or a policy string could print lines of its own

A retained file's name was printed as it stood. A name holding line breaks could add lines to the verifier's text output, including one reading `VERDICT: ESTABLISHED`. The exit code and the `--json` verdict were not affected: in the case run, the real verdict was FAILED with exit code 2, and the text held two lines starting `VERDICT`. `tools/rederive.py --steps` printed a Cedar policy's `canonicalise` string the same way, and there the exit code was 0.

**Who this reaches.** Anyone who read the text output of a record they did
not produce, or searched it for a line, and did not use the exit code.

**What to check.** These print a record's file names that hold a control
character, and its policy's `canonicalise` string:

```
python3 -c "import os,sys; print([n for n in os.listdir(sys.argv[1]) if any(ord(c) < 32 or ord(c) == 127 for c in n)])" <record>
python3 -c "import json,sys; print(repr(json.load(open(sys.argv[1])).get('canonicalise')))" <record>/policy.json
```

An empty list, and a string with no `\n` in it, mean no line was added.

### 3. Replaying or re-deriving a conformance record read files wherever its policy pointed

A conformance record's retained policy names where its corpus is and which files in it were used. The deciders `emitters/cedar_conformance.py` and `emitters/opa_conformance.py`, under `--replay`, and `tools/rederive.py` took the location from the policy as written. With the location a proper one, the Cedar decider still took each file name as written: an absolute path, or a name that climbs out with `..`. Each named file was read whole and digested, and the output said whether its digest matched the one the policy gave. A policy naming a device made the tool read until memory ran out, and one naming a named pipe made `python3 -m dr.verify --replay` wait without end.

**Who this reaches.** Anyone who replayed or re-derived a conformance record
from a producer they had no reason to trust.

**What to check.** This prints the corpus location a record's policy names,
and any file name in it that is absolute or climbs out:

```
python3 -c "import json,sys; p=json.load(open(sys.argv[1])); print(p.get('root'), [k for k in p.get('files', {}) if k.startswith('/') or '..' in k.split('/')])" <record>/policy.json
```

The location should be `$CEDAR_DRT_ROOT`, `$OPA_TESTDATA_ROOT` or
`vendor/cedar-integration-tests`, and the list empty. The three conformance
records committed here print exactly that.

### 4. Several tools could wait, run out of memory, or report their own fault as a result

`tools/rederive.py` and `tools/verify_arrival.py` waited without end on a record whose `record.json` was a named pipe. `tools/rederive.py` and `tools/corpus_coverage.py` waited on a ledger that was a named pipe, and read until memory ran out on a ledger that was a link to a device. `python3 -m dr.witness` waited on a record that was a named pipe, and `python3 -m dr.verify` waited when the file given to `--conformance-evidence` was one. For a named pipe or a device as the record or the ledger, `python3 -m dr.verify` refused at once.

`tools/rederive.py` exited with code 1 when it failed on a malformed record,
which is the code it uses to say a re-derivation differs. With a required
argument missing, `tools/verify_arrival.py`, `tools/rederive.py` and
`tools/corpus_coverage.py` exited with code 2, which in the first is the
code for FAILED. A script reading those codes could not tell a mistyped
command or a crash from a result. `tools/rederive.py --json` exited with
code 0 whatever it found: a record it does not drive left with code 2 as
text and with code 0 as JSON, carrying `"supported": false`.

**Who this reaches.** Anyone who ran those tools on a record they did not
produce, and anyone who acted on their exit codes alone.

**What to check.** The command under 1 prints a named pipe or a link if a
record's directory holds one. If `tools/rederive.py` exited 1 and printed a
Python traceback, it did not compare anything.

### 5. Conformance evidence the verifier could not use was reported as not supplied

`--conformance-evidence <file>` is how a reader checks a version that a record names as established. When the file did not exist, was not JSON, or was a result other than the one the record names, the verifier behaved as if no file had been given: it accepted the name on the producer's word and printed "not supplied". In the case run, the right file gave NOT ESTABLISHED, exit code 1, and the same command with two letters of the file name swapped gave ESTABLISHED, exit code 0.

**Who this reaches.** Anyone who verified a record that names an established
version, passed `--conformance-evidence`, and relied on the verdict.

**What to check.** If the `replay` line of that run says "not supplied; the
producer's claim", the file was not used.

### 6. Merging engine results wrote a file wherever a results file said

`tools/cedar_engine_drift.py merge` builds a file's path from the engine name inside each results file it is given. A results file whose engine name was a path made it write a file at that path, replacing one that was there.

**Who this reaches.** Anyone who ran `merge` on a results file that someone
else made. No page here asks a reader to.

**What to check.** The engine name in a results file should be one word of
the form `cedarpy-4.12.2`:

```
python3 -c "import json,sys; print(json.load(open(sys.argv[1])).get('engine'))" <results file>
```

### 7. A record given as the prior was used without checking that it was the predecessor

`tools/verify_arrival.py --prior-run <directory>` extends the range that `arrivals_accounted` judges back to the last arrival the prior record's rows name. It took that from whatever directory it was given. It did not check that the record there was the one this record names as its predecessor, or that the ledger beside it was the one that record signs. In the case run, a record that decided arrivals 2, 4 and 5 and left 3 out gave FAILED, exit code 2, without `--prior-run`. With `--prior-run` naming another record, whose rows name arrival 3, the range became "between 4 and 5" and the same record gave ESTABLISHED, exit code 0.

**Who this reaches.** Anyone who ran `tools/verify_arrival.py` with
`--prior-run` on records they did not produce, and relied on
`arrivals_accounted` or on the verdict.

**What to check.** The `arrivals_accounted` line says which range it judged:
"between N and M". This prints the first arrival the record's own rows name,
and N should not be after it:

```
python3 -c "import json,sys; print(min(json.loads(l)['ext']['arrival'] for l in open(sys.argv[1]) if l.strip()))" <record>/decisions.jsonl
```

And this checks that the directory given was the predecessor. `stream`
should read OK:

```
python3 -m dr.verify <record> --registry <registry> --prior <prior>/record.json
```

### 8. An inputs file the record does not cover was used as proof of what arrived

When a record's rows carry keyed digests, `tools/verify_arrival.py` recomputes the digest an attester signed from the input in `inputs.jsonl`. It took whatever that file held. It did not check that an input there was the one its row's digest is over, or that the record retains the file. In the case run, a keyed record that retains no inputs, whose three rows decided inputs that had not arrived, was given with an `inputs.jsonl` beside it holding the three inputs the attester had signed, and with the attester's log. `arrival` read OK and the verdict was ESTABLISHED, exit code 0. The same output carried a note that `inputs.jsonl` is a file the record does not name.

Where the record does retain its inputs and the file was replaced after
signing, `retained` failed and the verdict was FAILED, exit code 2. The
`arrival` line still read OK.

**Who this reaches.** Anyone who ran `tools/verify_arrival.py` on a record
with keyed digests that they did not produce, and relied on the `arrival`
line or on the verdict.

**What to check.** This prints the kind of digest a record's rows carry, and
whether the record retains its inputs:

```
python3 -c "import json,sys; d=sys.argv[1]; r=json.load(open(d+'/record.json')); row=json.loads(open(d+'/'+r['ledger']['path']).readline()); print(row['input_digest'].split(':')[0], 'inputs.jsonl' in r['retained'])" <record>
```

`sha256` means the rows are not keyed and this entry does not apply.
`hmac-sha256 True` means the record retains its inputs, and the `retained`
line of the run decides. `hmac-sha256 False` beside an `arrival` line that
read OK is the case above.

### 9. Re-derivation reported on a retained policy the rows do not name

`tools/rederive.py` and `tools/corpus_coverage.py` read a record's retained policy and inputs after checking them against the record's digests of those files. They did not check them against the rows. Each row carries the digest of the policy it was decided under and of its input, and a record can retain a policy that no row names. In the case run, the Cedar record committed here, with one member added to its policy and the record re-signed, gave "outcome agree 40 / 40", exit code 0, from `tools/rederive.py`. `python3 -m dr.verify` gave FAILED, exit code 2, for the same record, on `retained`.

**Who this reaches.** Anyone who ran `tools/rederive.py` or
`tools/corpus_coverage.py` on a record they did not produce and had not
verified, and relied on what it printed.

**What to check.** Verify the record. If `retained` reads OK, the policy and
inputs are the rows' and what these tools printed stands:

```
python3 -m dr.verify <record> --registry <registry>
```

### 10. Rows that name a policy the record does not retain were replayed under the one it does

A record lists the digest of every policy its rows were decided under, each row carries the digest of its own, and a record retains one `policy.json`. The verifier compares that file with the rows when they carry one policy digest. When they carried more it compared nothing, printed "policy matches the rows", and `--replay` re-decided every row under the one policy. In the case run, the Cedar record committed here, with twenty of its forty rows re-chained to name a policy that is not retained and the record re-signed, gave `retained` OK, `replay` OK "reproduced every outcome and reason", and VERDICT: ESTABLISHED, exit code 0. `tools/rederive.py` gave "outcome agree 40 / 40", exit code 0, for the same record. The outcomes are reproduced, under a policy twenty of the rows do not name, which shows nothing about those twenty.

**Who this reaches.** Anyone who relied on `replay` reading OK, or on what
`tools/rederive.py` or `tools/corpus_coverage.py` printed, for a record
whose `policy_digests` lists more than one digest. The writer in this
repository gives every row of a run one policy and does not make such a
record.

**What to check.** Count the policy digests the rows carry. If the answer
is 1, this does not reach the record:

```
python3 -c "import json,sys; print(len({json.loads(l)['policy_digest'] for l in open(sys.argv[1]) if l.strip()}))" <record>/decisions.jsonl
```

---

The rest is for all ten.

**What changed.** A file a record names is read by one function: beneath the record's directory, through no link at any step, only if it is a regular file, and up to a size limit. A script that rewrites a record's file writes through its counterpart. A conformance corpus is one of three names, and the files in it are read the same way. Every line a tool writes is escaped as one line. A command line that cannot be read exits 3 in every tool, a tool that cannot read what it was given says so in one line, and a limit of the reader's own leaves the property unknown. Evidence that cannot be used leaves `replay` unknown and says why. An engine name is checked before it becomes a file name. A prior record is used only when it is the one the record names and its ledger is the one it signs, and a prior that ends at or after the record's first arrival sets no range. An input is evidence of what a keyed row decided only when it recomputes that row's digest. The tools that re-derive and measure hold a retained policy and each retained input to the digests the rows carry. When the rows carry more than one policy digest, `retained` says the policy was not compared, replay is unknown, and those tools decline; the count is taken from the rows, and replay does not run for a record whose account of its rows has failed. `tools/rederive.py` exits with one code however its result is written.

**How it is held.** Three tests walk every tool a reader runs and fail on a direct read, a direct write, or a line written outside the one output function. One test plants a forged line in every string of a record and runs each reader command over it. The records used to find these defects are tests. Each guard has a row in `tests/MUTATIONS.md`: with the guard removed, a named test fails. Entries 7 to 10 each have a test built from the record that showed them.

**How it was found.** Between 23 and 30 November 2026, by building records meant to make a reader's tools do anything other than print a correct verdict, and running every reader command over each. Entries 1 to 6 were found in the course of that. Entries 7, 8 and 10 were found by a reader who had not written the code, in the fixes for the first six. Entry 9 was found while fixing what that reader reported.

**What is not known.** Whether any record using these was ever made by anyone. SDL has not seen one.

**What remains.** `merge` in the two engine-drift tools checks an engine name and still reads the results files a caller names with no size limit. The tools read a record's files from a directory, some of them more than once, and do not detect a file that another process changes during the run: verify a copy that nothing else is writing to. None of this was run on macOS.

## 19 November 2026: three defects in the trees of 1 and 2 November

**Trees that have them:** `eccb8b68ebf54d043b2dc2bb8b816f8cc5463738`, public from
1 November 2026, and `00293fec016261ccfe3d0966b6244cf9c99daf70`, public from
2 November 2026. **Fixed** in the tree that first carries this file.

Every statement of fact below was run, except where it says something is not
known.

### 1. Replaying an OPA record could write a file on the reader's machine

From the first public tree until this one, replaying an OPA record could write a file on the machine of whoever replayed it. `python3 -m dr.verify <record> --replay emitters.opa` builds the decider from the policy the record retains, and the decider wrote each file of that policy's bundle to a path made from the file's name. A name that was an absolute path, or began `..`, was written where it pointed, with the text the policy gave, replacing a file already there, and the record still verified ESTABLISHED.

**Who this reaches.** Anyone who replayed an OPA record they did not produce,
using `--replay emitters.opa`, on either tree above. Verifying without
`--replay` wrote nothing. No other decider here takes a file name from a policy.

**What to check.** If you replayed an OPA record from a producer you had no
reason to trust, look at the names in that record's retained policy. This
prints any that point outside the decider's folder:

```
python3 -c "import json,sys; print([k for k in json.load(open(sys.argv[1]))['bundle'] if k.startswith('/') or '..' in k])" <record>/policy.json
```

An empty list means that record wrote nothing outside. Every OPA record
committed in this repository names one bundle file, `policies.rego`.

**What changed**, in `emitters/opa.py`:

- A bundle file's name is no longer a path. Files are written under names the
  decider derives, in a folder of its own. The policy's name is a key and a
  label in messages.
- The input is passed to the engine on standard input and is not written.
  Before, the last input of a run stayed on disk in plain text, including after
  a run told not to retain inputs.
- The decider's folder is removed when the decider is finished.
- Each engine call runs under a limit set by the machine and not by the policy.
  Reaching it stops the engine and decides nothing: an emitter writes no row
  and replay reports `unknown`.
- The builtins the engine marks non-deterministic are refused, as well as the
  list kept here. Under OPA 1.21.3 that is eleven names where the list had
  seven.

No committed record, policy digest or captured output changed by a byte.

**How it is held.** `tests/test_a_policy_is_not_trusted_with_the_readers_machine.py`,
sixteen tests, and four rows of `tests/MUTATIONS.md`.

**How it was found.** On 18 November 2026, by reading the verifier as someone
who wanted to harm its reader would. That had not been done before.

**What is not known.** Whether any record using this was ever made by anyone.
SDL has not seen one.

**What remains.** A process that is killed outright leaves its folder behind.
Where a policy takes entities from the caller, that decision's entities are in
the folder until the next decision or the removal.

### 2. A revoked decider or attester key could be honoured for a document it signed after revocation

From the first public tree until this one, the holder of a revoked decider or attester key could sign a new document and have it honoured, by setting its `payload_hash` field to that of an older document the registry still trusted. A registry can revoke a key and keep trusting named documents it signed, by listing each one's hash under `trusted_after_revocation`, and three places asked the registry about the hash a document stated without first computing it. This reaches only a registry that revokes a key and lists at least one hash for it.

**The three places.** The check of a decider attestation (`dr/attest.py`), the
check of an input arrival when a decision is written (`dr/emit.py`), and the
arrival tool (`tools/arrive.py`). A signature here is over a document's
payload, which does not include its `payload_hash` field.

**Run on 19 November 2026.** Two attested runs under one decider key, the key
then revoked with the first run's attestation individually trusted, and each
attestation of the second run made to state that hash. Before the fix
`invocation` was established and the verdict was ESTABLISHED. After it
`invocation` is failed and the verdict is FAILED.

**Who this reaches.** A reader whose decider registry or attester registry
revokes a key and lists at least one hash under `trusted_after_revocation` for
it. A revoked key with nothing listed was refused before and is refused now.
The record itself, a receipt and a witness statement were already checked this
way and are unchanged. Every registry committed in this repository lists
nothing.

**What to check.** If your decider or attester registry has an entry with
`"status": "revoked"` and a non-empty `trusted_after_revocation`, verify again
on this tree any record that names that key.

**What changed.** The hash of an attestation or an arrival is computed from
the document and compared with the one it states, before the registry is asked
anything. A document that states a hash that is not its own is failed.

**How it is held.** `tests/test_a_stated_hash_is_computed_before_it_is_trusted.py`,
three tests, and three rows of `tests/MUTATIONS.md`.

**How it was found.** On 19 November 2026, in a search of this repository for
every place a value is read from a document's statement about itself where it
could be computed.

**What is not known.** Whether any registry in use lists an individually
trusted document for a revoked decider or attester key. SDL has not seen one.

### 3. The re-derivation tool could report on rows the record does not cover

From the first public tree until this one, `tools/rederive.py` could report full agreement about rows the record does not cover. It read the ledger, the policy and the inputs as `decisions.jsonl`, `policy.json` and `inputs.jsonl`, by those names, and compared none of them with the record, which names its own ledger file. Only whoever holds a record's signing key can make a record this reaches, and the verifier's own verdict was not affected.

**What the tool is for.** It re-decides a record's retained inputs with a
published engine and without the producer's decision code, so that a producer
whose decider does not decide as its policy says is caught.

**Run on 19 November 2026**, with a Cedar record committed here,
`examples/cedar/out/toolcalls-store`: the ledger written under another file
name with 30 of its 40 outcomes changed, the record signed again naming that
file, and the original `decisions.jsonl` left beside it. `python3 -m dr.verify`
reported ESTABLISHED, with a note that the directory holds a file the record
does not name. `python3 tools/rederive.py` reported `outcome agree 40 / 40`.
After the fix it reports 10 of 40.

**Who this reaches.** A reader who ran `tools/rederive.py` on a record from a
producer they had no reason to trust, and relied on its agreement figure.

**What to check.** Run the tool again on this tree. Where the files in the
directory are not the ones the record covers it now says so and reports
nothing. All 74 records committed here that parse name `decisions.jsonl` and
retain both other files by digest, and no result committed here changed.

**What changed.** The ledger is the file the record names. Its chain must end
at the record's terminal hash over the record's row count. The policy and the
inputs must be the bytes the record retains by digest. Otherwise the tool
reports nothing and says why. It still does not check the signature, which
needs a registry and is the verifier's.

**How it is held.** `tests/test_rederivation_reports_on_the_rows_the_record_covers.py`,
four tests, and three rows of `tests/MUTATIONS.md`.

**How it was found.** On 19 November 2026, in the same search as the second
entry.

**What is not known.** Whether any such record was ever made by anyone. SDL has
not seen one.

**What remains.** `tools/corpus_coverage.py` reads the same three files by
name and is not changed in this tree. It reports how much of a conformance
corpus exercises what a record depends on. Run it only on a record you have
verified and whose ledger is named `decisions.jsonl`.

**Since fixed.** `tools/corpus_coverage.py` is fixed in the tree that first
carries this line: it reads the files the record covers, or reports nothing
and says why.
