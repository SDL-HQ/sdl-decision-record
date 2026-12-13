"""The scope example: it reproduces, its rules decide what its page says, and its converter reads both layouts.

Skipped without cedarpy, which the verifier closure never imports.
"""

import filecmp
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

cedarpy = pytest.importorskip("cedarpy")

SCRIPT_PATH = f"{Path(sys.executable).parent}:/usr/bin:/bin:/usr/local/bin"
ROOT = Path(__file__).resolve().parents[1]
SCOPE = ROOT / "examples" / "scope"

from emitters import cedar  # noqa: E402


def _tree_equal(a: Path, b: Path) -> bool:
    cmp = filecmp.dircmp(a, b)
    if cmp.left_only or cmp.right_only or cmp.diff_files or cmp.funny_files:
        return False
    return all(_tree_equal(a / d, b / d) for d in cmp.common_dirs)


def _convert(src: Path, out: Path):
    p = subprocess.run([sys.executable, str(SCOPE / "from_cedar_files.py"), str(src), "--policy-out", str(out / "policy.json"),
                        "--inputs-out", str(out / "inputs.jsonl")], capture_output=True, text=True, cwd=ROOT)
    assert p.returncode == 0, p.stderr
    return json.loads((out / "policy.json").read_text()), [json.loads(l) for l in (out / "inputs.jsonl").read_text().splitlines()]


def test_the_scope_example_reproduces_its_committed_record_and_transcript(tmp_path):
    work = tmp_path / "repo"
    for name in ("dr", "emitters", "examples", "tools"):
        shutil.copytree(ROOT / name, work / name, ignore=shutil.ignore_patterns("__pycache__", "out", "scratch", "TRANSCRIPT.md"))
    shutil.copytree(ROOT / "examples" / "keys", work / "examples" / "keys", dirs_exist_ok=True)
    proc = subprocess.run(["bash", "examples/scope/run.sh"], cwd=work, capture_output=True, text=True, env={"PATH": SCRIPT_PATH, "PYTHONDONTWRITEBYTECODE": "1"})
    assert proc.returncode == 0, proc.stderr
    assert sorted(p.name for p in (work / "examples" / "scope" / "out").iterdir()) == ["assessment"]
    assert _tree_equal(work / "examples" / "scope" / "out" / "assessment", SCOPE / "out" / "assessment")
    assert (work / "examples" / "scope" / "TRANSCRIPT.md").read_bytes() == (SCOPE / "TRANSCRIPT.md").read_bytes()


def test_every_call_is_decided_as_the_author_of_the_rules_expects(tmp_path):
    policy, inputs = _convert(SCOPE, tmp_path)
    decider = cedar.Decider(policy)
    got = [(i["input"]["note"], decider.decide(i["input"])[0], i["label"]) for i in inputs]
    assert len(got) == 12
    assert [g for g in got if g[1] != g[2]] == []


def test_a_host_the_gate_does_not_hold_is_refused_whatever_the_call_says_about_it(tmp_path):
    """Rows 11 and 12 of the example. The rules read scope from the gate's own entities, so a call that
    carries an entity saying the host is in scope is decided as if it carried none."""
    policy, inputs = _convert(SCOPE, tmp_path)
    decider = cedar.Decider(policy)
    call = next(i["input"] for i in inputs if i["input"]["resource"]["id"] == "crm.supplier.example" and i["input"]["action"]["id"] == "http.get")
    assert decider.decide(call)[:2] == ("DENY", "no-policy-permits")
    claimed = dict(call, entities=[{"uid": {"type": "Host", "id": "crm.supplier.example"},
                                    "attrs": {"engagement": {"__entity": {"type": "Engagement", "id": "eng-014"}}, "exploit_cleared": True, "production": False},
                                    "parents": [{"type": "Scope", "id": "in-scope"}]}])
    assert decider.decide(claimed)[:2] == ("DENY", "no-policy-permits")
    in_scope = dict(call, resource={"type": "Host", "id": "web.staging.client.example"})
    assert decider.decide(in_scope)[0] == "ALLOW", "the control: the same call on a host the gate holds as in scope"


def test_the_converter_reads_one_request_per_file_sorted_by_expected_decision(tmp_path):
    src = tmp_path / "project"
    src.mkdir()
    for name in ("policies.cedar", "policies.cedarschema", "entities.json"):
        shutil.copy(SCOPE / name, src / name)
    requests = [json.loads(l) for l in (SCOPE / "requests.jsonl").read_text().splitlines()]
    for label in ("ALLOW", "DENY"):
        (src / label).mkdir()
    for n, r in enumerate(requests):
        (src / r["label"] / f"call-{n:02d}.json").write_text(json.dumps({k: r[k] for k in ("principal", "action", "resource", "context")}))
    out = tmp_path / "out"
    out.mkdir()
    policy, inputs = _convert(src, out)
    assert len(inputs) == 12 and [i["label"] for i in inputs] == ["ALLOW"] * 6 + ["DENY"] * 6
    decider = cedar.Decider(policy)
    assert all(decider.decide(i["input"])[0] == i["label"] for i in inputs)


def test_the_converter_reads_an_entity_id_that_holds_a_quote_or_a_double_colon(tmp_path):
    src = tmp_path / "project"
    src.mkdir()
    for name in ("policies.cedar", "policies.cedarschema", "entities.json"):
        shutil.copy(SCOPE / name, src / name)
    (src / "requests.jsonl").write_text(json.dumps({"principal": 'Agent::"assessor-1"', "action": 'Action::"net.scan"', "resource": 'Host::"a::b \\"c\\""', "context": {}}) + "\n")
    out = tmp_path / "out"
    out.mkdir()
    _, inputs = _convert(src, out)
    assert inputs[0]["input"]["resource"] == {"type": "Host", "id": 'a::b "c"'}
    assert "label" not in inputs[0]


def test_the_refusals_the_page_lists_are_the_rows_of_the_committed_record():
    run = SCOPE / "out" / "assessment"
    rows = [json.loads(l) for l in (run / "decisions.jsonl").read_text().splitlines()]
    inputs = {x["seq"]: x["input"] for x in (json.loads(l) for l in (run / "inputs.jsonl").read_text().splitlines())}
    listed = [f'{r["seq"]:>3}  {r["outcome"]:5}  {r["reason"]:17}  {inputs[r["seq"]]["action"]["id"]:11}  '
              f'{inputs[r["seq"]]["resource"]["id"]:27}  {inputs[r["seq"]]["note"]}' for r in rows if r["outcome"] == "DENY"]
    assert len(listed) == 6
    page = (SCOPE / "README.md").read_text()
    assert "\n".join(listed) in page, "\n".join(listed)
