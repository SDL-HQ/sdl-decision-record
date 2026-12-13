"""A decider SDL did not write: Microsoft's example policies, re-decided and recorded.

The policies under examples/acs are Microsoft's, from the examples of its
Agent Governance Toolkit, and so are the inputs and the decision each input
is labelled with. Nothing about them was written here: build_inputs.py
derives all of it from the pinned examples.

What is held, in the order a reader would doubt it. That the committed
records say what the transcript says they say, which needs nothing installed.
That they verify and replay under the engine. That the committed policies and
inputs are what the derivation produces from the pin. And that the decider
records a verdict or nothing: it never writes a decision the policy did not
give.
"""

import copy
import importlib.util
import json
import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dr import verify as V  # noqa: E402
from dr.canonical import digest_obj  # noqa: E402

HERE = ROOT / "examples" / "acs"
OUT = HERE / "out"
REGISTRY = ROOT / "examples" / "keys" / "registry.json"
EXPECTED = {  # decisions per example, as the build plan counted them from Microsoft's files
    "bank_agent": 9, "coding_agent": 4, "records_agent": 4, "research_agent": 4, "support_agent": 4,
    "bank_manager": 3, "document_dlp": 7, "workiq_collaboration_dlp": 3,
    "autogen_team_quickstart": 3, "crewai_invoice_quickstart": 3, "langchain_quickstart": 3,
}
HAVE_OPA = bool(os.environ.get("OPA_BIN") or shutil.which("opa"))
needs_opa = pytest.mark.skipif(not HAVE_OPA, reason="needs the opa binary (set OPA_BIN)")


def _rows(name):
    return [json.loads(line) for line in (OUT / name / "decisions.jsonl").read_text(encoding="utf-8").split("\n") if line]


def _policy(name):
    return json.loads((HERE / f"policy-{name}.json").read_text(encoding="utf-8"))


def _inputs(name):
    return [json.loads(line) for line in (HERE / f"inputs-{name}.jsonl").read_text(encoding="utf-8").split("\n") if line]


def _decider(policy):
    from emitters import acs_rego

    return acs_rego.Decider(policy)


# --- what the committed records say: nothing needs installing -----------------------------------


def test_every_recorded_decision_is_the_one_microsoft_states():
    assert sorted(p.name for p in OUT.iterdir() if p.is_dir()) == sorted(EXPECTED)
    counted = {name: len(_rows(name)) for name in EXPECTED}
    assert counted == EXPECTED and sum(counted.values()) == 47
    for name in EXPECTED:
        differ = [(r["seq"], r["outcome"], r["label"]) for r in _rows(name) if r["outcome"] != r["label"]]
        assert differ == [], name
    # The bank agent's nine use every decision the specification has but deny.
    assert sorted({r["outcome"] for r in _rows("bank_agent")}) == ["ALLOW", "ESCALATE", "TRANSFORM", "WARN"]


def test_every_input_names_where_microsoft_wrote_it_and_which_are_canonical():
    sources = json.loads((HERE / "SOURCES.json").read_text(encoding="utf-8"))
    assert sorted(sources) == sorted(EXPECTED)
    for name, source in sources.items():
        assert len(source["decisions"]) == EXPECTED[name] and source["left_out"] == [], name
        assert source["example"].startswith("policy-engine/examples/")
    # One input is written as the number the digest covers where Microsoft's file writes it 0.0.
    assert {n: s["written_as_the_digested_value_and_not_as_the_file_writes_it"] for n, s in sources.items() if s["written_as_the_digested_value_and_not_as_the_file_writes_it"]} == {
        "bank_agent": ["policy_input/agent_startup.canonical.json"]}
    # Nine inputs are what a host hands the policy. The other 38 were written for unit tests, and the transcript says so.
    assert [n for n, s in sources.items() if s["inputs"].startswith("canonical")] == ["bank_agent"]
    assert all(s["inputs"] == "inputs written in the example's Rego tests" for n, s in sources.items() if n != "bank_agent")
    transcript = (HERE / "TRANSCRIPT.md").read_text(encoding="utf-8")
    assert "They are not inputs a host produced." in transcript and "all: 47 of 47 agree" in transcript


def test_the_copies_carry_the_licence_they_came_under():
    """The notice is the file here, and it is the only thing that says whose
    the copies are. None of the eleven policy files carries a header of its
    own: the headers in those examples are on the test files, and what is
    taken from a test is its input and not its text. A copy keeps whatever
    its file had, which the derivation test holds byte for byte."""
    notice = (HERE / "LICENSE.agent-governance-toolkit").read_text(encoding="utf-8")
    assert "MIT License" in notice and "Copyright (c) Microsoft Corporation" in notice and "Permission is hereby granted" in notice
    headed = sorted(name for name in EXPECTED if any("Copyright" in text for text in _policy(name)["bundle"].values()))
    assert headed == []


def test_a_record_retains_the_policy_and_inputs_committed_beside_it():
    for name in EXPECTED:
        assert json.loads((OUT / name / "policy.json").read_text(encoding="utf-8")) == _policy(name), name
        retained = [json.loads(line)["input"] for line in (OUT / name / "inputs.jsonl").read_text(encoding="utf-8").split("\n") if line]
        assert retained == [item["input"] for item in _inputs(name)], name
        assert {r["policy_digest"] for r in _rows(name)} == {digest_obj(_policy(name))}, name


# --- under the engine ---------------------------------------------------------------------------


@needs_opa
def test_the_eleven_records_verify_and_replay():
    from emitters import acs_rego

    for name in EXPECTED:
        record = json.loads((OUT / name / "record.json").read_text(encoding="utf-8"))
        if record["decider"]["version"] != acs_rego.DECIDER_VERSION:
            pytest.skip(f"the records were made with {record['decider']['version']} and this engine is {acs_rego.DECIDER_VERSION}")
        report = V.verify_directory(OUT / name, REGISTRY, replay_module="emitters.acs_rego")
        assert report.state("replay") == "established", (name, [p for p in report.properties if p["property"] == "replay"])
        assert report.state("correctness") == "established", name
        assert report.verdict == V.ESTABLISHED, name


@needs_opa
def test_the_question_asked_is_the_manifests_for_the_inputs_intervention_point():
    policy = _policy("bank_agent")
    decider = _decider(policy)
    item = _inputs("bank_agent")[4]["input"]  # the tool call the demo escalates
    assert item["intervention_point"] == "pre_tool_call" and decider.decide(item)[0] == "ESCALATE"
    assert decider.enforcing() == digest_obj(policy)
    # Under another point's query the same input is decided otherwise: the map is part of what decided.
    swapped = copy.deepcopy(policy)
    swapped["queries"]["pre_tool_call"] = policy["queries"]["agent_startup"]
    assert _decider(swapped).decide(item)[0] == "ALLOW"
    assert digest_obj(swapped) != digest_obj(policy)

    for bad in (None, {}, [policy["query"]], {"input": 5}, {"input": "verdict"}):
        with pytest.raises(ValueError, match="policy.queries"):
            _decider({**policy, "queries": bad})


@needs_opa
def test_an_input_at_a_point_the_policy_gives_no_query_for_is_not_an_input():
    decider = _decider(_policy("coding_agent"))
    for not_an_input in ("text", {}, {"intervention_point": 3}, {"intervention_point": "agent_shutdown"}, {"policy_target": {}}):
        with pytest.raises(ValueError):
            decider.decide(not_an_input)


@needs_opa
def test_a_query_that_gives_no_verdict_is_never_written_as_a_decision():
    """What a host does when a policy gives it nothing usable is the host's
    behaviour and is not measured here. So the decider raises, and a run
    stops with no row for that input, where it could have written DENY."""
    policy = _policy("bank_agent")
    item = _inputs("bank_agent")[0]["input"]
    point = item["intervention_point"]
    package = policy["query"].rsplit(".", 1)[0]
    name, text = next(iter(policy["bundle"].items()))
    for rule, value in (("not_a_verdict", '"allow"'), ("no_decision", '{"reason": "x"}'), ("another_decision", '{"decision": "quarantine"}'),
                        ("reason_not_text", '{"decision": "deny", "reason": 7}'),
                        # A transform that says nothing of what it writes, and a decision that is not one and writes something.
                        ("transform_of_nothing", '{"decision": "transform", "reason": "x"}'),
                        ("allow_that_writes", '{"decision": "allow", "transform": {"value": "x"}}')):
        changed = copy.deepcopy(policy)
        changed["bundle"][name] = text + f"\n\n{rule} := {value}\n"
        changed["queries"][point] = f"{package}.{rule}"
        with pytest.raises(RuntimeError):
            _decider(changed).decide(item)
    undefined = copy.deepcopy(policy)
    undefined["queries"][point] = f"{package}.no_such_rule"
    with pytest.raises(RuntimeError, match="did not give a verdict"):
        _decider(undefined).decide(item)


@needs_opa
def test_a_transform_is_held_where_a_replay_compares_it(tmp_path):
    """A replay compares outcome and reason. What a transform decides is what
    it writes, so the digest of its body is in the reason, and the body is not
    in the row. The engine is asked directly here, outside the decider."""
    import subprocess

    from emitters.opa import opa_bin

    policy = _policy("bank_agent")
    files = []
    for n, text in enumerate(policy["bundle"].values()):
        files.append(tmp_path / f"p{n}.rego")
        files[-1].write_text(text, encoding="utf-8")
    transforms = [(item["input"], row) for item, row in zip(_inputs("bank_agent"), _rows("bank_agent")) if row["outcome"] == "TRANSFORM"]
    assert len(transforms) == 3
    for n, (item, row) in enumerate(transforms):
        given = tmp_path / f"input{n}.json"
        given.write_text(json.dumps(item), encoding="utf-8")
        cmd = [opa_bin(), "eval", "-f", "json", "-i", str(given), policy["queries"][item["intervention_point"]]]
        for f in files:
            cmd += ["-d", str(f)]
        asked = subprocess.run(cmd, capture_output=True, text=True)
        assert asked.returncode == 0, asked.stderr
        verdict = json.loads(asked.stdout)["result"][0]["expressions"][0]["value"]
        assert row["reason"] == f"{verdict['reason']} transform:{digest_obj(verdict['transform'])}"
        assert "ext" not in row and json.dumps(verdict["transform"], ensure_ascii=False) not in json.dumps(row, ensure_ascii=False)

    # Across the eleven records every transform is held this way, and nothing else is.
    for name in EXPECTED:
        for row in _rows(name):
            assert (row["outcome"] == "TRANSFORM") == (" transform:sha256:" in (row["reason"] or "")), (name, row["seq"])

    # The policy comes to write something else under the same reason: the replay no longer reproduces.
    name, text = next(iter(policy["bundle"].items()))
    assert text.count("ACCOUNT-REDACTED") >= 1
    changed = copy.deepcopy(policy)
    changed["bundle"][name] = text.replace("ACCOUNT-REDACTED", "REMOVED")
    then = [_decider(changed).decide(item) for item, _ in transforms]
    assert [o for o, _, _ in then] == ["TRANSFORM"] * 3
    assert [why.split(" transform:")[0] for _, why, _ in then] == [row["reason"].split(" transform:")[0] for _, row in transforms]
    assert any(why != row["reason"] for (_, why, _), (_, row) in zip(then, transforms))


# --- from the pin ---------------------------------------------------------------------------------


def test_the_committed_policies_and_inputs_are_what_the_derivation_produces_from_the_pin(tmp_path):
    root = os.environ.get("AGT_EXAMPLES_ROOT")
    if not HAVE_OPA or not root or not (Path(root) / "bank_agent").is_dir():
        pytest.skip("needs the opa binary and Microsoft's examples at the pin (AGT_EXAMPLES_ROOT; tools/fetch_agt.py)")
    pytest.importorskip("yaml")
    spec = importlib.util.spec_from_file_location("acs_build_inputs", HERE / "build_inputs.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    old = sys.argv
    sys.argv = ["build_inputs.py", str(tmp_path)]
    try:
        assert build.main() == 0
    finally:
        sys.argv = old
    derived = sorted(p.name for p in tmp_path.iterdir())
    assert derived == sorted([f"policy-{n}.json" for n in EXPECTED] + [f"inputs-{n}.jsonl" for n in EXPECTED] + ["SOURCES.json"])
    for name in derived:
        assert (tmp_path / name).read_bytes() == (HERE / name).read_bytes(), name


def test_the_derivation_reads_a_literal_as_the_engine_wrote_it_and_refuses_what_is_not_one():
    spec = importlib.util.spec_from_file_location("acs_build_inputs", HERE / "build_inputs.py")
    build = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(build)
    term = {"type": "object", "value": [[{"type": "string", "value": "n"}, {"type": "number", "value": 3}],
                                        [{"type": "string", "value": "xs"}, {"type": "array", "value": [{"type": "boolean", "value": True}, {"type": "null", "value": None}]}]]}
    assert build.literal(term) == {"n": 3, "xs": [True, None]}
    for not_a_literal in ({"type": "var", "value": "x"}, {"type": "set", "value": []}, {"type": "ref", "value": []},
                          {"type": "object", "value": [[{"type": "var", "value": "k"}, {"type": "number", "value": 1}]]},
                          {"type": "object", "value": [[{"type": "string", "value": "k"}, {"type": "number", "value": 1}]] * 2}):
        with pytest.raises(build.NotALiteral):
            build.literal(not_a_literal)
