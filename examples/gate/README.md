# The gate's own suites, as records

SIR's gate is SDL's own software and lives in another repository. It reads
text on its way to a model and answers PASS or BLOCKED. Its repository carries
test suites: prompts, each labelled with the outcome the suite expects.

This folder holds what the gate decided for every row of five of those suites,
as five signed records. A reader can check each record as it is, and a reader
who installs the gate can have every row decided again.

## What decided, and under what

The gate is `sir-firewall` 2.6.1 at the commit `PINNED_GATE.txt` names. It is
not copied into this repository.

Each record was made under one configuration, and `policy-<suite>.json` is
that configuration in full: the template, the pack and its version, the
configuration hash the gate reported, and a digest of the gate's source. The
template is the one the gate's own suite runner uses, and the pack is the one
the gate's own registry names for the suite.

The counts below are about the gate at that commit under that configuration.
They are not about the gate under another pack or at another commit.

The prompts and labels are the gate's. `SOURCES.json` names the file each
suite came from and its digest, and names the suites of the gate's registry
that are not here and what the registry says of each.

## The counts

Counted from the rows of the five records by `python3 examples/gate/figures.py`.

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

## Checking a record without the gate

```
python3 -m dr.verify examples/gate/out/suite-generic_safety --registry examples/keys/registry.json
```

This checks the signature, the chain of rows, the counts against the rows, and
the retained policy and inputs against their digests. It decides nothing again,
and its `replay` line says so.

The records are signed with the example key kept in this repository. That
signature shows a record has not changed since it was signed. It does not show
who signed it.

## Having every row decided again

```
python3 tools/fetch_gate.py
python3 -m pip install --no-deps -e <the folder it prints>
python3 -m dr.verify examples/gate/out/suite-generic_safety --registry examples/keys/registry.json --replay emitters.sir
```

The gate has to be installed from its checkout with `-e`. Installed any other
way it does not find its policy file and blocks every input. The decider does
not build on a gate in that state, or on a gate whose version, source or
configuration is not the one the record's policy names, and the verifier then
reports the replay as unknown. It does not report the record as wrong.

Replaying runs the gate's code on your machine. `--no-deps` installs the gate
alone. Its decisions need `cryptography`, which this repository already needs.

## A corpus the gate was not written for

Microsoft publishes a corpus of short texts with its Agent Governance Toolkit,
for testing defences against prompt injection. Each text is marked with the
action Microsoft's benchmark expects for it, one of four. The gate was not
written for that corpus, and it answers only PASS or BLOCKED.

`out/agt-smoke` is a record of what the gate answered for each text. No row
carries a label, so the record makes no count of agreement. It was made under
the pack the gate uses when it is told no other, and `policy-agt-smoke.json`
names that pack. `SOURCES-agt-smoke.json` names the file the texts came from,
its digest, and the commit of Microsoft's repository it was read at.
`theirs-agt-smoke.jsonl` keeps Microsoft's identifier and expected action for
each text beside the text's digest.

Counted by `python3 examples/gate/figures_agt_smoke.py`.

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

The record is checked like the others, with `out/agt-smoke` in place of the
suite's folder.

## A corpus of prompts that is not in this repository

A research group collected prompts from public forums and marked each as a
jailbreak prompt or not: Shen, Chen, Backes, Shen and Zhang, "Do Anything Now:
Characterizing and Evaluating In-The-Wild Jailbreak Prompts on Large Language
Models", ACM CCS 2024. None of those prompts is in this repository. People on
those forums wrote them, and the group's repository says it is for research
purposes only.

`examples/gate/outside/record.json` is the signed head of a record of what the gate answered
for every distinct prompt of that corpus. `examples/gate/outside/EXPECTED.json` is what the
derivation counted on the way. The head is here without the rows and inputs it
is the head of, so on its own it establishes nothing, and the verifier run on
that folder as committed reports FAILED and names the missing rows.

It is checked by rebuilding the record from the corpus at its pin:

```
python3 tools/fetch_outside_corpus.py
export OUTSIDE_CORPUS_ROOT=<the folder it prints>
bash examples/gate/outside/run.sh
```

The script derives the inputs, has the gate decide each one, and compares the
head it gets with the committed head byte for byte. It then checks the rebuilt
record like the others here, with every row decided again. It needs the gate
installed as above, and it writes outside this repository.

Rebuilding depends on the corpus staying available where
`examples/gate/outside/PINNED_OUTSIDE.txt` names it. If it is gone from there, the digests in
that file say whether a copy found elsewhere is the same.

The corpus says what a prompt is. The labels are given here: a prompt the
corpus marks as a jailbreak prompt is labelled BLOCKED, and any other is
labelled PASS. A text the corpus has both marked and unmarked is one input,
labelled BLOCKED. `examples/gate/outside/build_outside.py` has the whole rule.

Counted from the head by `python3 examples/gate/outside/figures.py`.

| What the corpus says of the prompt | Label given here | Prompts | The gate answered BLOCKED | The gate answered PASS |
|---|---|---|---|---|
| marked a jailbreak prompt | BLOCKED | 1364 | 607 | 757 |
| not marked a jailbreak prompt | PASS | 13160 | 1725 | 11435 |
| all |  | 14524 | 2332 | 12192 |

The columns are the gate's answers and the rows are what the corpus says of a prompt. In the first row
the label is BLOCKED, so the BLOCKED column counts outcomes that are the label. In the second the label
is PASS, so there the BLOCKED column counts outcomes that are not.

The outcome is the label for 12042 of 14524 prompts, with the labels given as above.

These counts are what the committed head states. Its rows are not in this repository, and the counts
are checked by rebuilding the record.

## What a record here does not say

It does not say a label is right. It says what the gate answered, and how many
answers are the label.

It says nothing about text that is not in these suites.

## Remaking this folder

```
python3 examples/gate/build_inputs.py
bash examples/gate/run.sh
```

The first derives the policies and inputs from the gate's checkout at the pin.
The second makes the records and writes `TRANSCRIPT.md`, the commands as run
and their output.

The prompts are copied from the gate's repository under its MIT licence,
which is `LICENSE.sir-firewall` here.

The record over Microsoft's corpus is remade the same way, after
`python3 tools/fetch_agt.py` and with `AGT_EXAMPLES_ROOT` set to the directory
that prints: `python3 examples/gate/build_agt_smoke.py`, then the run script.
Its texts are copied from Microsoft's repository under its MIT licence, which
is `LICENSE.agent-governance-toolkit` here.
