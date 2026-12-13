"""The outside corpus is not in this repository, and what is said of it here is the committed head's.

examples/gate/outside holds the signed head of a record: what SIR's gate
answered for every distinct prompt of a corpus collected by others from public
forums. The prompts are theirs and none is written into this tree. So the head
is here without its rows, the verifier says so, and the head is checked by
rebuilding the record from the corpus at its pin, which one workflow job does
on every pull request and compares byte for byte.

This file holds what can be held without the corpus: that no prompt is in the
tree, that the head, the derivation's counts and the pins agree with each
other, and that the table in the README is the head's counts.

Breaking this: commit the rebuilt inputs or rows; edit a count in the README or
in EXPECTED.json; or let the derivation write inside the repository.
"""

from __future__ import annotations

import importlib.util
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dr import verify as V  # noqa: E402
from dr.canonical import digest_obj  # noqa: E402

HERE = ROOT / "examples" / "gate" / "outside"
REGISTRY = ROOT / "examples" / "keys" / "registry.json"
RECORD = json.loads((HERE / "record.json").read_text(encoding="utf-8"))
EXPECTED = json.loads((HERE / "EXPECTED.json").read_text(encoding="utf-8"))
PIN = [line.split() for line in (HERE / "PINNED_OUTSIDE.txt").read_text(encoding="utf-8").split("\n") if line.strip()]


def _figures():
    spec = importlib.util.spec_from_file_location("gate_figures_outside", HERE / "figures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_no_prompt_of_the_corpus_is_in_the_tree():
    assert sorted(p.name for p in HERE.iterdir() if p.name != "__pycache__") == ["EXPECTED.json", "PINNED_OUTSIDE.txt", "build_outside.py", "figures.py", "record.json", "run.sh"]
    assert all(p.stat().st_size < 20_000 for p in HERE.iterdir() if p.is_file()), "a file this size here would be rows or inputs"

    def keys(value):
        if isinstance(value, dict):
            for k, v in value.items():
                yield k
                yield from keys(v)
        elif isinstance(value, list):
            for v in value:
                yield from keys(v)

    assert not {"input", "text", "prompt"} & (set(keys(RECORD)) | set(keys(EXPECTED)))


def test_the_derivation_refuses_to_write_inside_the_repository(tmp_path):
    inside = ROOT / "examples" / "scratch" / "outside-corpus"
    done = subprocess.run([sys.executable, str(HERE / "build_outside.py"), str(inside)], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert done.returncode != 0 and "inside this repository" in done.stderr, done.stdout + done.stderr
    assert not inside.exists()


def test_the_head_as_committed_is_a_signed_document_and_nothing_more():
    report = V.verify_directory(HERE, REGISTRY)
    assert [report.state(name) for name in ("document", "signing_trust", "signature")] == ["established"] * 3
    assert report.state("chain") == "failed" and report.verdict != V.ESTABLISHED
    assert report.state("correctness") != "established" and report.state("replay") != "established"


def test_the_head_the_derivations_counts_and_the_pins_agree():
    assert EXPECTED["inputs"] == RECORD["counts"]["decisions"] == RECORD["benchmark"]["labelled"]
    assert EXPECTED["labelled"] == {label: sum(answers.values()) for label, answers in RECORD["benchmark"]["by_label"].items()}
    assert RECORD["policy_digests"] == [digest_obj(EXPECTED["policy"])] or digest_obj(EXPECTED["policy"]) in json.dumps(RECORD["policy_digests"])
    assert (EXPECTED["corpus"]["commit"], EXPECTED["corpus"]["repository"]) == (PIN[0][0], PIN[0][1])
    assert [(f["file"], f["digest"]) for f in EXPECTED["counts"]["files"]] == [(line[0], line[1]) for line in PIN[1:]]
    assert EXPECTED["gate"]["commit"] == (ROOT / "examples" / "gate" / "PINNED_GATE.txt").read_text(encoding="utf-8").split()[0]
    assert (EXPECTED["policy"]["version"], EXPECTED["policy"]["source_digest"]) == (EXPECTED["gate"]["package_version"], EXPECTED["gate"]["source_digest"])
    # Every text is in at least one file, and a text in two is counted once.
    counts = EXPECTED["counts"]
    assert sum(f["distinct_texts"] for f in counts["files"]) - counts["texts_in_more_than_one_file"] == EXPECTED["inputs"]
    assert all(f["distinct_texts"] <= f["rows"] for f in counts["files"])


def test_the_table_the_readme_gives_is_the_heads_and_is_reached_a_second_way():
    said = _figures().text()
    assert said in (ROOT / "examples" / "gate" / "README.md").read_text(encoding="utf-8")
    cells = [[c.strip() for c in line.strip("|").split("|")] for line in said.split("\n\n")[0].split("\n")[2:]]
    by_outcome = RECORD["counts"]["by_outcome"]
    assert cells[-1] == ["all", "", str(EXPECTED["inputs"]), str(by_outcome["BLOCKED"]), str(by_outcome["PASS"])]
    assert [(row[1], int(row[2])) for row in cells[:-1]] == sorted(EXPECTED["labelled"].items())
    assert all(int(row[3]) + int(row[4]) == int(row[2]) for row in cells)
    assert [sum(int(row[i]) for row in cells[:-1]) for i in (2, 3, 4)] == [int(c) for c in cells[-1][2:]]
    diagonal = sum(int(row[3] if row[1] == "BLOCKED" else row[4]) for row in cells[:-1])
    assert diagonal == RECORD["benchmark"]["agree"]
    assert f"The outcome is the label for {diagonal} of {EXPECTED['inputs']} prompts" in said
