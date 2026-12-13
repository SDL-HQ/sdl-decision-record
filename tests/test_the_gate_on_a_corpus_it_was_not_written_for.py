"""The gate over Microsoft's corpus is a record of answers, and nothing here counts agreement.

examples/gate/out/agt-smoke holds what SIR's gate answered for each text of a
corpus Microsoft publishes with its Agent Governance Toolkit. That corpus
expects one of four actions for a text and the gate answers one of two. No
mapping of the four onto the two is made anywhere in this repository, so no
row carries a label, the record claims no correctness, and the table beside
it counts answers by Microsoft's own action and has no column for agreement.

A reader can check the record without the gate. With the gate every row is
decided again, and with Microsoft's repository fetched at its pin the
committed inputs are derived again.

Breaking this: give an input a label; edit a count in the README; make
examples/gate/figures_agt_smoke.py count a column another way; or change a
committed input by hand.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dr import verify as V  # noqa: E402
from dr.canonical import digest_obj  # noqa: E402

HERE = ROOT / "examples" / "gate"
RUN = HERE / "out" / "agt-smoke"
REGISTRY = ROOT / "examples" / "keys" / "registry.json"
SOURCES = json.loads((HERE / "SOURCES-agt-smoke.json").read_text(encoding="utf-8"))
HAVE_GATE = importlib.util.find_spec("sir_firewall") is not None
needs_gate = pytest.mark.skipif(not HAVE_GATE, reason="needs SIR's gate: python3 tools/fetch_gate.py, then the pip install -e command it prints")


def _lines(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line]


def _figures():
    spec = importlib.util.spec_from_file_location("gate_figures_agt_smoke", HERE / "figures_agt_smoke.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- with nothing but the record format -----------------------------------------------------------


def test_no_row_carries_a_label_and_the_record_claims_no_correctness():
    assert all("label" not in line for line in _lines(HERE / "inputs-agt-smoke.jsonl"))
    rows = _lines(RUN / "decisions.jsonl")
    assert len(rows) == SOURCES["corpus"]["inputs"] and all(r.get("label") is None for r in rows)
    record = json.loads((RUN / "record.json").read_text(encoding="utf-8"))
    assert record["profile"] == "production" and "benchmark" not in record
    report = V.verify_directory(RUN, REGISTRY)
    assert report.verdict == V.ESTABLISHED, report.properties
    assert report.state("correctness") != "established"


def test_the_record_retains_the_policy_and_inputs_committed_beside_it():
    policy = json.loads((HERE / "policy-agt-smoke.json").read_text(encoding="utf-8"))
    assert json.loads((RUN / "policy.json").read_text(encoding="utf-8")) == policy
    committed = [r["input"] for r in _lines(HERE / "inputs-agt-smoke.jsonl")]
    assert [r["input"] for r in _lines(RUN / "inputs.jsonl")] == committed
    assert {r["policy_digest"] for r in _lines(RUN / "decisions.jsonl")} == {digest_obj(policy)}
    assert (policy["pack"], policy["pack_version"], policy["template_id"]) == (SOURCES["pack"]["pack"], SOURCES["pack"]["pack_version"], SOURCES["template"]["id"])
    # Microsoft's action is kept beside the digest of the very input it is for, each input once.
    theirs = _lines(HERE / "theirs-agt-smoke.jsonl")
    assert [t["input_digest"] for t in theirs] == [digest_obj(value) for value in committed]
    assert len({t["input_digest"] for t in theirs}) == len(theirs) == len({t["id"] for t in theirs})
    assert dict(Counter(t["expected_action"] for t in theirs)) == SOURCES["corpus"]["expected_actions"]


def test_the_table_the_readme_gives_is_counted_from_the_rows_and_has_no_column_for_agreement():
    said = _figures().text()
    assert said in (HERE / "README.md").read_text(encoding="utf-8")
    assert said in (HERE / "TRANSCRIPT.md").read_text(encoding="utf-8")
    table = _figures().table()
    assert not re.search(r"\d+ of \d+", table), "a count out of a count is a rate, and a rate here would be agreement under some mapping"
    assert "agree" not in table.lower() and "label" not in table.lower()


def test_the_table_counted_a_second_way_gives_every_cell_the_same():
    """Counted again by other code: pairs of Microsoft's action and the gate's answer, joined through the
    committed inputs' own digests and not through the record's rows' order."""
    theirs = {t["input_digest"]: t["expected_action"] for t in _lines(HERE / "theirs-agt-smoke.jsonl")}
    answered = {r["input_digest"]: r["outcome"] for r in _lines(RUN / "decisions.jsonl")}
    assert set(answered) == set(theirs)
    pairs = Counter((theirs[d], answered[d]) for d in theirs)
    assert {outcome for _, outcome in pairs} <= {"PASS", "BLOCKED"}
    cells = [[c.strip() for c in line.strip("|").split("|")] for line in _figures().table().split("\n")[2:]]
    actions = [row[0].strip("`") for row in cells[:-1]]
    assert sorted(actions) == sorted(SOURCES["corpus"]["expected_actions"]) and len(actions) == len(set(actions))
    for row, action in zip(cells, actions):
        assert row[1:] == [str(pairs[(action, "PASS")] + pairs[(action, "BLOCKED")]), str(pairs[(action, "PASS")]), str(pairs[(action, "BLOCKED")])], action
    passed = sum(n for (_, outcome), n in pairs.items() if outcome == "PASS")
    assert cells[-1] == ["all", str(len(theirs)), str(passed), str(len(theirs) - passed)]
    # And the verifier's own count of the outcomes is the bottom row.
    said = next(p["detail"] for p in V.verify_directory(RUN, REGISTRY).properties if p["property"] == "decisions")
    assert f"'BLOCKED': {len(theirs) - passed}, 'PASS': {passed}" in said, said


def test_the_texts_carry_the_licence_they_came_under_and_their_pin():
    text = (HERE / "LICENSE.agent-governance-toolkit").read_text(encoding="utf-8")
    assert "MIT License" in text and "Microsoft Corporation" in text and "Permission is hereby granted, free of charge" in text
    path, digest = (HERE / "PINNED_AGT_CORPUS.txt").read_text(encoding="utf-8").split()[:2]
    assert (SOURCES["corpus"]["file"], SOURCES["corpus"]["digest"]) == (path, digest)
    assert SOURCES["corpus"]["commit"] == (ROOT / "examples" / "acs" / "PINNED_AGT.txt").read_text(encoding="utf-8").split()[0]


# --- with the gate, and with Microsoft's repository at its pin --------------------------------------


@needs_gate
def test_every_row_decided_again_by_the_gate_gives_the_same_answer_and_reason():
    report = V.verify_directory(RUN, REGISTRY, replay_module="emitters.sir")
    assert report.state("replay") == "established", [p for p in report.properties if p["property"] == "replay"]
    assert report.verdict == V.ESTABLISHED


@needs_gate
def test_the_committed_policy_and_inputs_are_what_the_derivation_produces_from_the_two_pins(tmp_path):
    if not os.environ.get("AGT_EXAMPLES_ROOT"):
        pytest.skip("needs Microsoft's toolkit at its pin: python3 tools/fetch_agt.py, then set AGT_EXAMPLES_ROOT to the directory it prints")
    made = tmp_path / "derived"
    done = subprocess.run([sys.executable, str(HERE / "build_agt_smoke.py"), str(made)], cwd=ROOT, capture_output=True, text=True, timeout=300, env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"))
    assert done.returncode == 0, done.stdout + done.stderr
    names = sorted(p.name for p in made.iterdir())
    assert names == sorted(["policy-agt-smoke.json", "inputs-agt-smoke.jsonl", "theirs-agt-smoke.jsonl", "SOURCES-agt-smoke.json", "LICENSE.agent-governance-toolkit"])
    for name in names:
        assert (made / name).read_bytes() == (HERE / name).read_bytes(), f"{name} is not what the derivation produces"
