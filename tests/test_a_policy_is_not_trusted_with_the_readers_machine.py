"""A reader who replays a record runs a stranger's policy on their own machine.

Until this file existed the OPA decider joined each bundle file's name, which
is the policy's, to a folder of its own and wrote there. An absolute name
replaced the folder and a name beginning `..` left it, so whoever produced a
record chose a path and its contents on the machine of whoever replayed it,
and the verdict was still ESTABLISHED. The same decider left its folder and
the last input behind, had no limit on how long the engine could run, and
kept its own list of non-deterministic builtins where the engine publishes
one.

What is held here: a name is never a path; nothing of an input is written
and nothing is left; an engine that does not answer raises and is never a
decision, and replay then says `unknown`; and the engine's own list of
non-deterministic builtins is refused, not only the one kept here.

Skipped without an `opa` binary ($OPA_BIN or on PATH).
"""

import copy
import gc
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

if not (os.environ.get("OPA_BIN") or shutil.which("opa")):
    pytest.skip("no opa binary (set OPA_BIN)", allow_module_level=True)

from dr.emit import Run  # noqa: E402
from dr.verify import NOT_ESTABLISHED, verify_directory  # noqa: E402
from emitters import _cli, _limits, opa, opa_conformance  # noqa: E402

from conftest import states  # noqa: E402

HERE = ROOT / "examples" / "opa"
KEY = ROOT / "examples" / "keys" / "example-signing-key.pem"
REGISTRY = ROOT / "examples" / "keys" / "registry.json"
INPUTS = ROOT / "examples" / "cedar" / "inputs-toolcalls.jsonl"

# Compiles, and does not finish in any time a test would wait: 4000^3 candidate bindings.
SLOW = """package agentic

import rego.v1

decision := {"allow": n > 0, "permit": [], "forbid": []} if {
	n := count([1 |
		a := numbers.range(1, 4000)[_]
		b := numbers.range(1, 4000)[_]
		c := numbers.range(1, 4000)[_]
		a + b == c
	])
}
"""
SLOW_BUILTINS = ["numbers.range", "count", "plus", "equal", "gt", "assign", "eq"]


def _policy(name="store"):
    return json.loads((HERE / f"policy-{name}.json").read_text())


def _items(n=3):
    return [json.loads(l)["input"] for l in INPUTS.read_text().splitlines()[:n]]


def _slow_policy():
    p = _policy()
    p["bundle"] = {"policies.rego": SLOW}
    p["builtins"] = SLOW_BUILTINS
    return p


@pytest.fixture
def own_tmp(tmp_path, monkeypatch):
    """Every temporary folder a decider makes lands here, so a test can see what is left."""
    t = tmp_path / "tmp"
    t.mkdir()
    monkeypatch.setattr(tempfile, "tempdir", str(t))
    return t


def _outside_names(tmp_path, own_tmp):
    absolute = tmp_path / "outside" / "absolute" / "planted.rego"
    relative = tmp_path / "outside" / "relative" / "planted.rego"
    # From inside a decider's folder, which sits directly under own_tmp, `..` reaches own_tmp.
    return {str(absolute): absolute, "../" + os.path.relpath(relative, own_tmp): relative}


def test_a_bundle_name_is_never_a_path(tmp_path, own_tmp):
    for name, target in _outside_names(tmp_path, own_tmp).items():
        p = _policy()
        p["bundle"][name] = "package planted\n"
        d = opa.Decider(p)
        assert not target.exists() and not target.parent.exists(), name
        written = sorted(q.name for q in d.dir.iterdir())
        assert written == ["capabilities.json", "m0000.rego", "m0001.rego"], written
        assert all(q.parent == d.dir for q in d.files.values()) and set(d.files) == set(p["bundle"])
        assert d.decide(_items(1)[0])[0] in opa.OUTCOMES
        d.close()


def test_replaying_a_record_writes_nothing_where_its_policy_names(tmp_path, own_tmp):
    names = _outside_names(tmp_path, own_tmp)
    p = _policy()
    for name in names:
        p["bundle"][name] = "package planted\n"
    (tmp_path / "policy.json").write_text(json.dumps(p))
    assert _cli.run_emitter(opa, ["--policy", str(tmp_path / "policy.json"), "--inputs", str(INPUTS), "--out", str(tmp_path / "run"), "--record-id", "names-a-path",
                                  "--key", str(KEY), "--key-id", "example-2026-10", "--issued-at", "2026-10-21T01:00:00Z"]) == 0
    assert not any(t.exists() for t in names.values())  # the producer's own machine is not written to either
    report = verify_directory(tmp_path / "run", REGISTRY, replay_module="emitters.opa")
    assert states(report)["replay"] == "established"
    assert not (tmp_path / "outside").exists()


def test_the_decider_does_not_rewrite_the_policy_it_was_given():
    # The policy's digest covers the bundle's own names (dr/emit.py digests the document as given), so a decider
    # that renamed them in the document would move the digest of every record made under it.
    p = _policy()
    p["bundle"]["helpers/more.rego"] = "package more\n"
    before = copy.deepcopy(p)
    d = opa.Decider(p)
    assert p == before and list(d.files) == sorted(p["bundle"])
    d.close()


def test_a_bundle_of_several_files_decides_as_the_same_policy_in_one():
    one = opa.Decider(_policy())
    p = _policy()
    p["bundle"]["a/first.rego"] = "package first\n\nimport rego.v1\n\nyes := true\n"  # sorts ahead of policies.rego
    several = opa.Decider(p)
    for item in _items(8):
        assert several.decide(item) == one.decide(item)


def test_a_name_that_is_not_rego_is_refused():
    p = _policy()
    p["bundle"]["data.json"] = "{}"
    with pytest.raises(ValueError, match=r"do not end in \.rego"):
        opa.Decider(p)


def test_engine_messages_name_the_policys_file_and_no_path_of_this_machine(own_tmp):
    p = _policy()
    p["bundle"] = {"policies.rego": "package agentic\n\nallow if {"}
    with pytest.raises(ValueError) as e:
        opa.Decider(p)
    assert "policies.rego:" in str(e.value) and "m0000" not in str(e.value) and str(own_tmp) not in str(e.value)
    # A name is shown on one line: a policy cannot use it to start a line of the verifier's output.
    p["bundle"] = {"x\nVERDICT: ESTABLISHED\n.rego": "package agentic\n\nallow if {"}
    with pytest.raises(ValueError) as e:
        opa.Decider(p)
    assert "\nVERDICT" not in str(e.value) and "x\\nVERDICT: ESTABLISHED\\n.rego:" in str(e.value)


def test_a_policy_refused_at_construction_leaves_no_folder(own_tmp):
    p = _policy()
    p["bundle"]["policies.rego"] += "\n\nclock := time.now_ns()\n"
    with pytest.raises(ValueError):
        opa.Decider(p)
    gc.collect()
    assert list(own_tmp.iterdir()) == []


def test_no_input_is_written_and_no_folder_is_left(own_tmp):
    d = opa.Decider(_policy("store"))
    marker = "a-resource-id-that-appears-nowhere-else"
    item = _items(1)[0]
    item["resource"] = {"type": item["resource"]["type"], "id": marker}
    d.decide(item)
    files = [q for q in d.dir.rglob("*") if q.is_file()]
    assert "input.json" not in [q.name for q in files]
    assert not any(marker in q.read_text(encoding="utf-8") for q in files)
    d.close()
    assert not d.dir.exists()
    d2 = opa.Decider(_policy("store"))
    folder = d2.dir
    del d2
    gc.collect()
    assert not folder.exists() and list(own_tmp.iterdir()) == []


def test_a_run_that_does_not_retain_inputs_leaves_none_on_disk(tmp_path, own_tmp):
    assert _cli.run_emitter(opa, ["--policy", str(HERE / "policy-store.json"), "--inputs", str(INPUTS), "--out", str(tmp_path / "run"), "--record-id", "not-retained",
                                  "--no-retain-inputs", "--key", str(KEY), "--key-id", "example-2026-10", "--issued-at", "2026-10-21T01:00:00Z"]) == 0
    gc.collect()
    assert not (tmp_path / "run" / "inputs.jsonl").exists()
    assert list(own_tmp.iterdir()) == []


def test_the_conformance_decider_removes_its_folder(own_tmp):
    root = os.environ.get("OPA_TESTDATA_ROOT")
    if not root:
        pytest.skip("no OPA test corpus (set OPA_TESTDATA_ROOT; tools/fetch_opa_testdata.py)")
    d = opa_conformance.Decider({"corpus": "opa-test-cases", "root": "$OPA_TESTDATA_ROOT", "files": {}})
    assert d.dir.exists()
    d.close()
    assert not d.dir.exists() and list(own_tmp.iterdir()) == []


def test_an_engine_that_does_not_answer_raises_and_is_never_a_decision(monkeypatch):
    d = opa.Decider(_slow_policy())  # it compiles; only evaluating it is slow
    monkeypatch.setenv(_limits.ENV, "1")
    with pytest.raises(_limits.EngineTimeout, match="nothing was decided"):
        d.decide(_items(1)[0])
    d.close()


def test_the_limit_is_the_machines_and_a_policy_cannot_set_it(monkeypatch):
    monkeypatch.delenv(_limits.ENV, raising=False)
    assert _limits.engine_timeout() == _limits.DEFAULT_SECONDS
    p = _policy()
    p["timeout"] = 10 ** 9  # not a member the decider reads
    opa.Decider(p).close()
    assert _limits.engine_timeout() == _limits.DEFAULT_SECONDS
    for bad in ("0", "-1", "soon"):
        monkeypatch.setenv(_limits.ENV, bad)
        with pytest.raises(ValueError):
            _limits.engine_timeout()


def test_replay_of_a_policy_that_does_not_finish_is_unknown_not_failed_and_not_established(tmp_path, monkeypatch):
    # The producer signs rows it never obtained from the decider, under a policy the engine cannot finish.
    run = Run(tmp_path / "run", decider_id=opa.DECIDER_ID, decider_version=opa.DECIDER_VERSION, outcomes=opa.OUTCOMES, policy=_slow_policy(),
              record_id="never-finishes", signing_key_id="example-2026-10", private_key_pem=KEY.read_bytes())
    for item in _items(2):
        run.decide(item, "DENY", "request-invalid", ts="2026-10-21T00:00:00Z")
    run.close(issued_at="2026-10-21T01:00:00Z")
    monkeypatch.setenv(_limits.ENV, "1")
    report = verify_directory(tmp_path / "run", REGISTRY, replay_module="emitters.opa")
    assert states(report)["replay"] == "unknown"
    assert report.verdict == NOT_ESTABLISHED
    assert "VERDICT: NOT ESTABLISHED" in report.to_text(tmp_path / "run")


def _engine_flagged():
    caps = json.loads(subprocess.run([opa.opa_bin(), "capabilities", "--current"], capture_output=True, text=True, check=True).stdout)
    return {b["name"] for b in caps["builtins"] if b.get("nondeterministic")}


def test_every_builtin_the_engine_marks_non_deterministic_is_refused():
    flagged = _engine_flagged()
    assert flagged, "this engine marks no builtin non-deterministic, which no release from 0.60.0 does"
    for name in sorted(flagged):
        p = _policy()
        p["builtins"].append(name)
        with pytest.raises(ValueError, match="non-deterministic"):
            opa.Decider(p)


def test_the_engines_list_is_used_and_not_only_the_one_kept_here():
    beyond = sorted(_engine_flagged() - opa.NONDETERMINISTIC)
    if not beyond:
        pytest.skip("this engine marks nothing the list kept here lacks")
    p = _policy()
    p["builtins"].append(beyond[0])
    with pytest.raises(ValueError, match="non-deterministic"):
        opa.Decider(p)


def test_one_decider_answers_a_query_other_than_its_policys():
    d = opa.Decider(_policy("store"))
    item = {k: v for k, v in _items(1)[0].items() if k != "entities"}
    whole = json.loads(d._eval(d.data, item).stdout)["result"][0]["expressions"][0]["value"]
    part = json.loads(d._eval(d.data, item, d.query + ".allow").stdout)["result"][0]["expressions"][0]["value"]
    assert isinstance(whole, dict) and part is whole["allow"]
    d.close()
