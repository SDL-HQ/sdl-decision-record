"""An engine that is a library is called in a child, and a child that cannot answer is never a decision.

Found on 10 December 2026 on the published tree. A signed record whose Cedar
policy nested parentheses about 700 deep ended `dr.verify --replay emitters.cedar`
and `tools/rederive.py` with a segmentation fault: exit 139, nothing printed.
`cedarpy` is a library, it was called inside the reader's process, and an
engine that overruns its stack does not raise. A caller's request carrying a
parent chain 10,000 deep ended the emitter the same way. That case is not run
here: on the way to ending, the engine took 4.7 GB for a chain of 7,000, and a
test that asks a shared machine for that is not one to keep.

The first half holds the transport (dr/child.py) with a stand-in that ends,
stalls and raises on request, because whether the real engine ends at a given
depth depends on the stack this machine gives a process. The second half holds
the Cedar call sites to it, and runs the real policy with the one assertion
that is true on every machine: the tool reports, and is not ended.
"""

import json
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
KEY = ROOT / "examples" / "keys" / "example-signing-key.pem"
REG = ROOT / "examples" / "keys" / "registry.json"

from dr import child  # noqa: E402

SCHEMA = "entity U in [U]; entity R; action a appliesTo { principal: U, resource: R, context: {} };"
REQUEST = {"principal": {"type": "U", "id": "u0"}, "action": {"type": "Action", "id": "a"}, "resource": {"type": "R", "id": "r"}, "context": {}, "entities": []}
DEPTH = 3000


def _policy(when="true"):
    return {"engine": "cedar", "schema": SCHEMA, "policies": f"permit(principal, action, resource) when {{ {when} }};", "canonicalise": "none", "entities": "caller"}


NESTED = "(" * DEPTH + "true" + ")" * DEPTH


@pytest.fixture
def stand_in(monkeypatch):
    monkeypatch.syspath_prepend(str(Path(__file__).resolve().parent))
    c = child.Child("_a_child_that_misbehaves", "the stand-in engine")
    yield c
    c.close()


# --- the transport -----------------------------------------------------------
def test_an_answer_comes_back_and_the_child_is_kept(stand_in):
    assert stand_in.call("echo", value={"a": [1, "é", None]}) == {"a": [1, "é", None]}
    assert stand_in.call("pid") == stand_in.call("pid") != __import__("os").getpid()


def test_a_child_ended_by_a_signal_is_engine_died_and_the_next_call_has_another(stand_in):
    first = stand_in.call("pid")
    with pytest.raises(child.EngineDied, match=r"ended without answering \(ended by SIGSEGV\); nothing was decided"):
        stand_in.call("signal")
    assert stand_in.call("echo", value=1) == 1
    assert stand_in.call("pid") != first


def test_a_child_that_exits_is_engine_died_and_says_the_code(stand_in):
    with pytest.raises(child.EngineDied, match=r"ended without answering \(exit 7\)"):
        stand_in.call("exit", code=7)


def test_a_child_that_does_not_answer_is_stopped_at_the_machines_limit(stand_in, monkeypatch):
    monkeypatch.setenv(child.ENV, "1")
    began = time.monotonic()
    with pytest.raises(child.EngineTimeout, match=r"did not answer within 1 s \(\$DECIDER_ENGINE_TIMEOUT\); nothing was decided"):
        stand_in.call("sleep", seconds=30)
    assert time.monotonic() - began < 15
    monkeypatch.delenv(child.ENV)
    assert stand_in.call("echo", value="after") == "after"


def test_what_the_engine_raised_comes_back_with_its_type_and_its_text(stand_in):
    with pytest.raises(child.EngineRaised) as e:
        stand_in.call("raise", text="the engine's own words")
    assert (e.value.kind, str(e.value)) == ("ValueError", "the engine's own words")
    with pytest.raises(child.EngineRaised) as e:
        stand_in.call("raise", text="key")
    assert e.value.kind == "KeyError"
    assert stand_in.call("echo", value=2) == 2, "a child whose engine raised is still there"


def test_an_operation_the_child_does_not_have_is_raised_and_not_a_death(stand_in):
    with pytest.raises(child.EngineRaised) as e:
        stand_in.call("no-such-operation")
    assert e.value.kind == "KeyError"


def test_something_that_is_not_an_answer_is_engine_died(stand_in):
    with pytest.raises(child.EngineDied, match="something that is not an answer"):
        stand_in.call("garbage")


def test_what_a_handler_prints_does_not_reach_the_answers(stand_in):
    assert stand_in.call("chatty", value=[1, 2]) == [1, 2]


def test_the_limit_named_by_the_program_engines_is_this_one():
    from emitters import _limits

    assert _limits.EngineTimeout is child.EngineTimeout and _limits.engine_timeout is child.engine_timeout
    assert (_limits.ENV, _limits.DEFAULT_SECONDS) == (child.ENV, child.DEFAULT_SECONDS)


# --- the Cedar call sites ----------------------------------------------------
cedarpy = pytest.importorskip("cedarpy")

from emitters import _cedar_engine, _cli, cedar, cedar_conformance  # noqa: E402


def _ends(*a, **k):
    raise child.EngineDied("the Cedar engine (cedarpy) ended without answering (ended by SIGSEGV); nothing was decided")


def _stalls(*a, **k):
    raise child.EngineTimeout("the Cedar engine (cedarpy) did not answer within 60 s ($DECIDER_ENGINE_TIMEOUT); nothing was decided")


def test_the_control_an_ordinary_policy_is_decided_through_the_child():
    assert cedar.Decider(_policy()).decide(REQUEST)[:2] == ("ALLOW", "policy0")
    assert cedar.Decider(_policy("false")).decide(REQUEST)[:2] == ("DENY", "no-policy-permits")


def test_no_reader_or_decider_calls_the_cedar_binding_in_its_own_process():
    """The binding is called in `serve()` of the two modules that are the child's side, and nowhere else."""
    import ast

    calls = {}
    for path in sorted([*ROOT.glob("dr/*.py"), *ROOT.glob("emitters/*.py"), *ROOT.glob("tools/*.py"), *ROOT.glob("examples/**/*.py")]):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        inside_serve = {id(n) for f in ast.walk(tree) if isinstance(f, ast.FunctionDef) and f.name in ("serve", "authorize_with") for n in ast.walk(f)}
        found = sorted({n.func.attr for n in ast.walk(tree) if isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute)
                        and isinstance(n.func.value, ast.Name) and n.func.value.id == "cedarpy" and id(n) not in inside_serve})
        if found:
            calls[str(path.relative_to(ROOT))] = found
    assert calls == {}, calls
    for name in ("emitters/_cedar_engine.py", "tools/cedar_direct.py"):
        assert "cedarpy.is_authorized" in (ROOT / name).read_text(), name


@pytest.mark.parametrize("how, error", [(_ends, child.EngineDied), (_stalls, child.EngineTimeout)])
def test_an_engine_that_ended_or_did_not_answer_is_never_a_decision(monkeypatch, how, error):
    decider = cedar.Decider(_policy())
    monkeypatch.setattr(_cedar_engine._ENGINE, "call", how)
    with pytest.raises(error, match="nothing was decided"):
        decider.decide(REQUEST)
    with pytest.raises(error):
        cedar.Decider(_policy())


def test_what_the_engine_itself_refuses_is_still_request_invalid(monkeypatch):
    decider = cedar.Decider(_policy())

    def refuses(op, **args):
        raise child.EngineRaised("ValueError", "the engine's own words about the request")

    monkeypatch.setattr(_cedar_engine._ENGINE, "call", refuses)
    assert decider.decide(REQUEST) == ("DENY", "request-invalid", {"error": "the engine's own words about the request"})


def test_the_conformance_decider_does_not_turn_an_ended_engine_into_an_outcome(monkeypatch, tmp_path):
    root = tmp_path / "c"
    (root / "corpus-tests").mkdir(parents=True)
    (root / "corpus-tests" / "t.cedar").write_text("permit(principal, action, resource);")
    (root / "corpus-tests" / "t.cedarschema").write_text("entity U; action a appliesTo { principal: U, resource: U };")
    (root / "corpus-tests" / "t.entities.json").write_text("[]")
    (root / "corpus-tests" / "t.json").write_text(json.dumps({"policies": "corpus-tests/t.cedar", "schema": "corpus-tests/t.cedarschema", "entities": "corpus-tests/t.entities.json",
        "requests": [{"principal": {"type": "U", "id": "x"}, "action": {"type": "Action", "id": "a"}, "resource": {"type": "U", "id": "y"}, "context": {}, "decision": "allow", "reason": ["policy0"]}]}))
    monkeypatch.setenv("CEDAR_DRT_ROOT", str(root))
    d = cedar_conformance.Decider(cedar_conformance.corpus_policy(root, ["corpus-tests/t.json"], "$CEDAR_DRT_ROOT"))
    assert d.decide({"test": "corpus-tests/t.json", "request": 0})[:2] == ("ALLOW", "policy0")
    monkeypatch.setattr(_cedar_engine._ENGINE, "call", _ends)
    with pytest.raises(child.EngineDied):
        d.decide({"test": "corpus-tests/t.json", "request": 0})


def _inputs(tmp_path, n=1):
    (tmp_path / "inputs.jsonl").write_text("".join(json.dumps({"input": REQUEST, "ts": "2026-12-10T00:00:00Z"}) + "\n" for _ in range(n)))
    return tmp_path / "inputs.jsonl"


def _argv(tmp_path, policy):
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    return ["--policy", str(tmp_path / "policy.json"), "--inputs", str(_inputs(tmp_path)), "--out", str(tmp_path / "out"),
            "--key", str(KEY), "--key-id", "example-2026-10", "--record-id", "t", "--issued-at", "2026-12-10T00:00:00Z"]


def test_an_emitter_whose_engine_ended_on_the_policy_refuses_with_its_own_code_and_writes_nothing(monkeypatch, tmp_path, capsys):
    monkeypatch.setattr(_cedar_engine._ENGINE, "call", _ends)
    with pytest.raises(SystemExit) as e:
        _cli.run_emitter(cedar, _argv(tmp_path, _policy()))
    assert e.value.code == 2
    assert "the policy was not read by the engine" in capsys.readouterr().err
    assert not (tmp_path / "out").exists()


def test_an_emitter_whose_engine_ended_on_an_input_refuses_and_signs_no_record(monkeypatch, tmp_path, capsys):
    real = _cedar_engine._ENGINE.call
    monkeypatch.setattr(_cedar_engine._ENGINE, "call", lambda op, **a: _ends() if op == "authorize" else real(op, **a))
    with pytest.raises(SystemExit) as e:
        _cli.run_emitter(cedar, _argv(tmp_path, _policy()))
    assert e.value.code == 2
    assert "input 1:" in capsys.readouterr().err
    assert not (tmp_path / "out" / "record.json").exists()


# --- the real policy, on whatever stack this machine gives -------------------
def _a_signed_record_naming_cedar(tmp_path, policy):
    """What a producer who does not run the engine writes: the Cedar decider's name over any policy."""
    from types import SimpleNamespace
    from dr.canonical import digest_obj

    class Decider:
        def __init__(self, p):
            self._e = digest_obj(p)

        def enforcing(self):
            return self._e

        def decide(self, item):
            return "ALLOW", "policy0", None

    stand_in = SimpleNamespace(DECIDER_ID=cedar.DECIDER_ID, DECIDER_VERSION=cedar.DECIDER_VERSION, OUTCOMES=cedar.OUTCOMES, Decider=Decider)
    assert _cli.run_emitter(stand_in, _argv(tmp_path, policy)) == 0
    return tmp_path / "out"


def _run(*argv):
    return subprocess.run([sys.executable, *argv], cwd=ROOT, capture_output=True, text=True, timeout=300)


def test_the_control_a_record_with_an_ordinary_policy_replays(tmp_path):
    run = _a_signed_record_naming_cedar(tmp_path, _policy())
    p = _run("-m", "dr.verify", str(run), "--registry", str(REG), "--replay", "emitters.cedar")
    assert p.returncode == 0 and "VERDICT: ESTABLISHED" in p.stdout, p.stdout + p.stderr


def test_a_record_whose_policy_is_nested_thousands_deep_gets_a_verdict(tmp_path):
    run = _a_signed_record_naming_cedar(tmp_path, _policy(NESTED))
    p = _run("-m", "dr.verify", str(run), "--registry", str(REG), "--replay", "emitters.cedar")
    assert p.returncode in (0, 1), f"exit {p.returncode}: the verifier was ended, or faulted\n{p.stderr[-400:]}"
    assert "VERDICT:" in p.stdout
    replay = next(l for l in p.stdout.splitlines() if " replay " in l)
    # Either the engine read the policy on this machine's stack, or it did not and replay says so.
    assert replay.split()[0] in ("OK", "UNKNOWN"), replay
    if replay.split()[0] == "UNKNOWN":
        assert "nothing was decided" in replay and p.returncode == 1


def test_rederive_reports_on_the_same_record(tmp_path):
    run = _a_signed_record_naming_cedar(tmp_path, _policy(NESTED))
    p = _run("tools/rederive.py", str(run))
    assert p.returncode in (0, 2), f"exit {p.returncode}\n{p.stderr[-400:]}"
    if p.returncode == 2:
        assert "not in a form this tool drives" in p.stdout + p.stderr and "nothing was decided" in p.stdout + p.stderr


def test_rederive_does_not_turn_an_ended_engine_into_an_outcome(monkeypatch):
    from tools import cedar_direct, rederive

    monkeypatch.setattr(cedar_direct._ENGINE, "call", _ends)
    with pytest.raises(child.EngineDied):
        rederive.engine_cedarpy({k: REQUEST[k] for k in ("principal", "action", "resource", "context")}, _policy()["policies"], [], SCHEMA)

    def refuses(op, **args):
        raise child.EngineRaised("ValueError", "the engine's own words")

    monkeypatch.setattr(cedar_direct._ENGINE, "call", refuses)
    assert rederive.engine_cedarpy({}, "", [], None)[:2] == ("DENY", "request-invalid")


def test_the_coverage_parse_survives_the_nested_policy_and_an_ended_engine_is_a_record_it_does_not_measure(monkeypatch, tmp_path):
    from tools import cedar_direct, corpus_coverage

    try:
        corpus_coverage.policy_dimensions_from_ast(_policy(NESTED)["policies"])
    except (child.EngineDied, ValueError):
        pass
    assert corpus_coverage.policy_dimensions_from_ast(_policy()["policies"])["effect"] == {"permit"}, "the child is there for the next call"
    run = _a_signed_record_naming_cedar(tmp_path, _policy())
    monkeypatch.setattr(cedar_direct._ENGINE, "call", _ends)
    with pytest.raises(corpus_coverage.NotACedarRecord, match="nothing was decided"):
        corpus_coverage.check(run, tmp_path, parser="ast")



# --- what the engine raises keeps its meaning through the child ----------------
# Found by a hostile pass over the tree that first called the engine in a child.
# In-process, text the engine could not read raised ValueError, which the reading
# tools take as the record's shape. From the child it is an EngineRaised, and one
# call site let it through as a fault of the tool.
def _a_conformance_record_whose_corpus_policy_the_engine_cannot_read(tmp_path, monkeypatch):
    root = tmp_path / "corpus"
    (root / "corpus-tests").mkdir(parents=True)
    (root / "corpus-tests" / "t.cedarjson").write_text("{not a policy set")
    (root / "corpus-tests" / "t.cedarschema").write_text("entity U; action a appliesTo { principal: U, resource: U };")
    (root / "corpus-tests" / "t.entities.json").write_text("[]")
    (root / "corpus-tests" / "t.json").write_text(json.dumps({"policies": "corpus-tests/t.cedarjson", "schema": "corpus-tests/t.cedarschema", "entities": "corpus-tests/t.entities.json",
        "requests": [{"principal": {"type": "U", "id": "x"}, "action": {"type": "Action", "id": "a"}, "resource": {"type": "U", "id": "y"}, "context": {}, "decision": "allow", "reason": ["policy0"]}]}))
    monkeypatch.setenv("CEDAR_DRT_ROOT", str(root))
    policy = cedar_conformance.corpus_policy(root, ["corpus-tests/t.json"], "$CEDAR_DRT_ROOT")
    from types import SimpleNamespace

    class Decider:
        def __init__(self, p):
            self._d = cedar_conformance.Decider(p)

        def enforcing(self):
            return self._d.enforcing()

        def decide(self, item):
            return "ALLOW", "policy0", None

    stand_in = SimpleNamespace(DECIDER_ID=cedar_conformance.DECIDER_ID, DECIDER_VERSION=cedar_conformance.DECIDER_VERSION, OUTCOMES=cedar_conformance.OUTCOMES, Decider=Decider)
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    (tmp_path / "inputs.jsonl").write_text(json.dumps({"input": {"test": "corpus-tests/t.json", "request": 0}, "ts": "2026-12-12T00:00:00Z"}) + "\n")
    assert _cli.run_emitter(stand_in, ["--policy", str(tmp_path / "policy.json"), "--inputs", str(tmp_path / "inputs.jsonl"), "--out", str(tmp_path / "out"),
                                       "--key", str(KEY), "--key-id", "example-2026-10", "--record-id", "t", "--issued-at", "2026-12-12T00:00:00Z"]) == 0
    return tmp_path / "out", root


def test_a_corpus_policy_the_engine_cannot_read_is_the_records_to_both_tools(tmp_path, monkeypatch):
    run, root = _a_conformance_record_whose_corpus_policy_the_engine_cannot_read(tmp_path, monkeypatch)
    env = {**__import__("os").environ, "CEDAR_DRT_ROOT": str(root)}
    v = subprocess.run([sys.executable, "-m", "dr.verify", str(run), "--registry", str(REG), "--replay", "emitters.cedar_conformance"], cwd=ROOT, capture_output=True, text=True, env=env)
    assert v.returncode == 1 and "UNKNOWN replay" in v.stdout and "VERDICT: NOT ESTABLISHED" in v.stdout, v.stdout + v.stderr
    r = subprocess.run([sys.executable, "tools/rederive.py", str(run)], cwd=ROOT, capture_output=True, text=True, env=env)
    said = r.stdout + r.stderr
    assert r.returncode == 2, f"exit {r.returncode}: {said[-300:]}"
    assert "VERIFIER ERROR" not in said and "not in a form this tool drives" in said and "ValueError" in said, said


def test_the_name_written_for_what_an_engine_raised_is_the_engines_own():
    assert child.raised_as(child.EngineRaised("ValueError", "Errors: x")) == "ValueError"
    assert child.raised_as(KeyError("k")) == "KeyError"
    assert child.raised_as(child.EngineDied("gone")) == "EngineDied"


def test_the_corpus_count_names_what_the_engine_raised_as_the_engine_did(tmp_path, monkeypatch):
    from tools import cedar_conformance as counting

    _, root = _a_conformance_record_whose_corpus_policy_the_engine_cannot_read(tmp_path, monkeypatch)
    out = counting.run_corpus(root, ["corpus-tests/t.json"])
    assert out["raised"] == 1
    (kind, count), = out["raised_kinds"]
    assert count == 1 and kind.startswith("ValueError: error serializing"), kind


def test_the_drift_replay_names_what_the_engine_raised_as_the_engine_did(tmp_path, monkeypatch):
    from tools import cedar_engine_drift as drift

    run, _ = _a_conformance_record_whose_corpus_policy_the_engine_cannot_read(tmp_path, monkeypatch)
    monkeypatch.setattr(drift, "SAMPLE", run)
    out = drift.forced_replay()
    assert out["raised"] == out["rows"] == 1
    kind = out["first_difference"]["replay"]
    assert kind[0] == "raised" and kind[1].startswith("ValueError: error serializing"), kind
