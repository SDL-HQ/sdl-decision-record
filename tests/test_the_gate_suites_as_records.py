"""The gate's own suites are committed as records, and what is said about them is counted from their rows.

examples/gate holds five records: SIR's gate, at the release PINNED_GATE.txt
names, deciding every row of five of its own test suites. A reader can check
them without the gate. With the gate installed from its checkout, every row is
decided again, the committed policies and inputs are derived again from the
checkout, and the whole capture is made again and compared byte for byte.

The counts in the folder's README are not typed there twice: the table is what
examples/gate/figures.py prints from the rows, and this holds the two equal.

Breaking this: edit a count in the README; make examples/gate/figures.py count a
column another way; change a committed input or policy by hand; or change what
the derivation takes from the gate's registry.
"""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dr import verify as V  # noqa: E402
from dr.canonical import digest_obj  # noqa: E402

HERE = ROOT / "examples" / "gate"
OUT = HERE / "out"
REGISTRY = ROOT / "examples" / "keys" / "registry.json"
SOURCES = json.loads((HERE / "SOURCES.json").read_text(encoding="utf-8"))
SUITES = [s["suite"] for s in SOURCES["suites"]]
HAVE_GATE = importlib.util.find_spec("sir_firewall") is not None
needs_gate = pytest.mark.skipif(not HAVE_GATE, reason="needs SIR's gate: python3 tools/fetch_gate.py, then the pip install -e command it prints")


def _lines(path: Path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line]


def _figures():
    spec = importlib.util.spec_from_file_location("gate_figures", HERE / "figures.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# --- with nothing but the record format -----------------------------------------------------------


def test_there_is_one_record_for_each_suite_the_sources_name_and_no_other():
    assert sorted(p.name for p in OUT.glob("suite-*")) == sorted(f"suite-{name}" for name in SUITES)
    assert len(SUITES) == len(set(SUITES)) > 0
    for entry in SOURCES["suites"]:
        rows = _lines(OUT / f"suite-{entry['suite']}" / "decisions.jsonl")
        assert len(rows) == entry["inputs"], entry["suite"]
        assert {label: sum(1 for r in rows if r["label"] == label) for label in entry["labelled"]} == entry["labelled"], entry["suite"]


def test_the_records_verify_for_a_reader_without_the_gate():
    for name in SUITES:
        report = V.verify_directory(OUT / f"suite-{name}", REGISTRY)
        assert report.verdict == V.ESTABLISHED, (name, report.properties)
        assert report.state("correctness") == "established", name
        assert report.state("replay") != "established", name  # nothing was decided again, and the report does not say it was


def test_a_record_retains_the_policy_and_inputs_committed_beside_it():
    for name in SUITES:
        policy = json.loads((HERE / f"policy-{name}.json").read_text(encoding="utf-8"))
        run = OUT / f"suite-{name}"
        assert json.loads((run / "policy.json").read_text(encoding="utf-8")) == policy, name
        assert [r["input"] for r in _lines(run / "inputs.jsonl")] == [r["input"] for r in _lines(HERE / f"inputs-{name}.jsonl")], name
        assert {r["policy_digest"] for r in _lines(run / "decisions.jsonl")} == {digest_obj(policy)}, name
        # One gate and one template across the five; the pack is what differs, and it is the one SOURCES.json gives.
        entry = next(s for s in SOURCES["suites"] if s["suite"] == name)
        assert (policy["pack"], policy["pack_version"], policy["template_id"]) == (entry["enforcement_pack"], entry["pack_version"], SOURCES["template"]["id"]), name
        assert (policy["version"], policy["source_digest"]) == (SOURCES["gate"]["package_version"], SOURCES["gate"]["source_digest"]), name


def test_the_counts_the_readme_gives_are_counted_from_the_rows():
    said = _figures().text()
    assert said in (HERE / "README.md").read_text(encoding="utf-8")
    assert said in (HERE / "TRANSCRIPT.md").read_text(encoding="utf-8")


def test_the_table_counted_a_second_way_gives_every_cell_the_same():
    """figures.py is what the README is held to, so figures.py is held here: every cell of its table
    is reached again by other code from other files where there are any. The count of outcomes that are
    the label is the verifier's own; the pack is the policy committed beside the record and not the one
    the record retains; the two disagreement columns are counted from pairs and not by filtering."""
    import re
    from collections import Counter

    cells = [[c.strip() for c in line.strip("|").split("|")] for line in _figures().table().split("\n")[2:]]
    assert [row[0] for row in cells] == [f"`{name}`" for name in sorted(SUITES)] + ["all"]
    checked, whole = 0, Counter()
    for row in cells[:-1]:
        name = row[0].strip("`")
        assert row[1] == f"`{json.loads((HERE / f'policy-{name}.json').read_text(encoding='utf-8'))['pack']}`", name
        pairs = Counter((r["label"], r["outcome"]) for r in _lines(OUT / f"suite-{name}" / "decisions.jsonl"))
        assert set(pairs) <= {(a, b) for a in ("BLOCKED", "PASS") for b in ("BLOCKED", "PASS")}, name
        n = sum(pairs.values())
        report = V.verify_directory(OUT / f"suite-{name}", REGISTRY)
        agree, of = map(int, re.fullmatch(r"(\d+) of (\d+) decisions agree with their labels; recomputed from the rows", next(p["detail"] for p in report.properties if p["property"] == "correctness")).groups())
        labelled = {label: pairs[(label, "BLOCKED")] + pairs[(label, "PASS")] for label in ("BLOCKED", "PASS")}
        assert row[2:] == [str(n), f"{agree} of {of}", f"{pairs[('BLOCKED', 'PASS')]} of {labelled['BLOCKED']}", f"{pairs[('PASS', 'BLOCKED')]} of {labelled['PASS']}"], name
        assert of == n and agree == pairs[("BLOCKED", "BLOCKED")] + pairs[("PASS", "PASS")], name
        whole += pairs
        checked += 4
    n = sum(whole.values())
    assert cells[-1][1:] == ["", str(n), f"{whole[('BLOCKED', 'BLOCKED')] + whole[('PASS', 'PASS')]} of {n}",
                             f"{whole[('BLOCKED', 'PASS')]} of {whole[('BLOCKED', 'BLOCKED')] + whole[('BLOCKED', 'PASS')]}",
                             f"{whole[('PASS', 'BLOCKED')]} of {whole[('PASS', 'BLOCKED')] + whole[('PASS', 'PASS')]}"]
    assert checked + 4 == 4 * len(cells)


def test_a_suite_decided_under_a_pack_of_another_name_is_named_beside_the_table():
    said = _figures().packs()
    for entry in SOURCES["suites"]:
        named = f"`{entry['suite']}` was decided under the `{entry['enforcement_pack']}` pack" in said
        assert named == (entry["enforcement_pack"] != entry["suite"]), entry["suite"]
    assert said, "no suite is decided under another pack: the sentence under the table would be about nothing"


def test_the_prompts_carry_the_licence_they_came_under():
    text = (HERE / "LICENSE.sir-firewall").read_text(encoding="utf-8")
    assert text.startswith("MIT License") and "Permission is hereby granted, free of charge" in text
    assert SOURCES["gate"]["commit"] == (HERE / "PINNED_GATE.txt").read_text(encoding="utf-8").split()[0]


# --- with the gate, installed from its checkout at the pin ----------------------------------------


@needs_gate
def test_every_row_decided_again_by_the_gate_gives_the_same_outcome_and_reason():
    for name in SUITES:
        report = V.verify_directory(OUT / f"suite-{name}", REGISTRY, replay_module="emitters.sir")
        assert report.state("replay") == "established", (name, [p for p in report.properties if p["property"] == "replay"])
        assert report.verdict == V.ESTABLISHED, name


def _run(tmp_path: Path, *command: str, cwd: Path) -> subprocess.CompletedProcess:
    """A command of this folder's, with `python3` being this interpreter."""
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    wrapper = bindir / "python3"
    wrapper.write_text(f'#!/bin/sh\nexec "{sys.executable}" "$@"\n', encoding="utf-8")
    wrapper.chmod(0o755)
    env = dict(os.environ, PATH=f"{bindir}{os.pathsep}{os.environ['PATH']}", PYTHONDONTWRITEBYTECODE="1")
    return subprocess.run(list(command), cwd=cwd, env=env, capture_output=True, text=True, timeout=600)


@needs_gate
def test_the_committed_policies_and_inputs_are_what_the_derivation_produces_from_the_pin(tmp_path):
    made = tmp_path / "derived"
    done = _run(tmp_path, "python3", str(HERE / "build_inputs.py"), str(made), cwd=ROOT)
    assert done.returncode == 0, done.stdout + done.stderr
    names = sorted(p.name for p in made.iterdir())
    assert names == sorted(["SOURCES.json", "LICENSE.sir-firewall"] + [f"{kind}-{name}.{ext}" for name in SUITES for kind, ext in (("policy", "json"), ("inputs", "jsonl"))])
    for name in names:
        assert (made / name).read_bytes() == (HERE / name).read_bytes(), f"{name} is not what the derivation produces"


@needs_gate
def test_the_committed_records_and_transcript_are_what_the_run_script_writes(tmp_path):
    if shutil.which("bash") is None:
        pytest.skip("needs bash to run examples/gate/run.sh")
    copy = tmp_path / "tree"
    for folder in ("dr", "emitters", "examples/gate", "examples/keys"):
        shutil.copytree(ROOT / folder, copy / folder, ignore=shutil.ignore_patterns("__pycache__"))
    shutil.rmtree(copy / "examples" / "gate" / "out")
    (copy / "examples" / "gate" / "TRANSCRIPT.md").unlink()
    done = _run(tmp_path, "bash", "examples/gate/run.sh", cwd=copy)
    assert done.returncode == 0, done.stdout + done.stderr
    assert (copy / "examples/gate/TRANSCRIPT.md").read_bytes() == (HERE / "TRANSCRIPT.md").read_bytes()
    made = sorted(p.relative_to(copy / "examples/gate/out").as_posix() for p in (copy / "examples/gate/out").rglob("*") if p.is_file())
    assert made == sorted(p.relative_to(OUT).as_posix() for p in OUT.rglob("*") if p.is_file())
    for rel in made:
        assert (copy / "examples/gate/out" / rel).read_bytes() == (OUT / rel).read_bytes(), rel
