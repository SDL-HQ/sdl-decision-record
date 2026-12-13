"""The decider states the policy it decided under, and the gate refuses a row that would say otherwise.

Every row names the run's policy digest, which the producer derives from the
policy document it was handed. Until this change nothing in a record came from
the decider's own view of what it had loaded: an attestation signed the digest
copied out of the row, so the verifier compared a value with a copy of itself.
Here the decider derives the digest, the gate compares before it writes, and
the attestation signs what the decider said.
"""

import copy
import json
import os
import shutil
from pathlib import Path

import pytest

from dr import attest
from dr.canonical import digest_obj
from dr.emit import PolicyStateRefused, Run
from dr.signing import generate_private_key_pem, public_key_pem
from emitters import cedar, cedar_conformance, cedar_lean, classrouter, opa, opa_conformance, ratelimit, toolgate

ROOT = Path(__file__).resolve().parents[1]

POLICY = {"tools": {"echo": {"args": {"text": "string"}}}}
ITEM = {"tool": "echo", "args": {"text": "hello"}}


def _run(directory: Path, *, attested: bool):
    producer, gate = generate_private_key_pem(), generate_private_key_pem()
    kw = {"decider_key_id": "gate", "decider_private_key_pem": gate} if attested else {}
    run = Run(directory, decider_id=toolgate.DECIDER_ID, decider_version=toolgate.DECIDER_VERSION, outcomes=toolgate.OUTCOMES, policy=POLICY,
              record_id="stated-run", signing_key_id="producer", private_key_pem=producer, **kw)
    return run, toolgate.Decider(copy.deepcopy(POLICY)), producer, gate


def test_a_decider_that_states_another_policy_is_refused_and_nothing_is_written(tmp_path):
    run, decider, *_ = _run(tmp_path / "run", attested=False)
    o, why, ext = decider.decide(ITEM)
    run.decide(ITEM, o, why, ext=ext, enforcing=decider.enforcing())
    other = toolgate.Decider({"tools": {"echo": {"args": {"text": "string"}}, "rm": {"args": {}}}})
    with pytest.raises(PolicyStateRefused, match="this run names"):
        run.decide(ITEM, o, why, ext=ext, enforcing=other.enforcing())
    assert len((tmp_path / "run" / "decisions.jsonl").read_text().splitlines()) == 1
    assert len((tmp_path / "run" / "inputs.jsonl").read_text().splitlines()) == 1


def test_an_attested_decision_needs_the_deciders_statement(tmp_path):
    run, decider, *_ = _run(tmp_path / "run", attested=True)
    o, why, ext = decider.decide(ITEM)
    with pytest.raises(PolicyStateRefused, match="has not stated"):
        run.decide(ITEM, o, why, ext=ext)
    assert (tmp_path / "run" / "decisions.jsonl").read_text() == ""
    assert (tmp_path / "run" / attest.ATTESTATIONS_FILE).read_text() == ""


def test_the_attestation_signs_what_the_decider_said_and_the_verifier_holds_the_row_to_it(tmp_path):
    run, decider, producer, gate = _run(tmp_path / "run", attested=True)
    o, why, ext = decider.decide(ITEM)
    row = run.decide(ITEM, o, why, ext=ext, enforcing=decider.enforcing())
    run.close(issued_at="2026-11-18T00:00:00Z")
    record = json.loads((tmp_path / "run" / "record.json").read_text())
    dreg = {"registry_version": 1, "keys": [{"key_id": "gate", "status": "active", "public_key_pem": public_key_pem(gate)}]}
    preg = {"registry_version": 1, "keys": [{"key_id": "producer", "status": "active", "public_key_pem": public_key_pem(producer)}]}
    a = attest.load(tmp_path / "run" / attest.ATTESTATIONS_FILE, tmp_path / "run")
    assert a[0]["policy_digest"] == decider.enforcing() == row["policy_digest"]
    assert attest.check(a, record, [row], dreg, preg)[0] == "established"
    # A decider that had decided under another policy signs that policy. The row
    # the producer wrote names the run's, and the verifier fails it on the field.
    stated = digest_obj({"tools": {}})
    other = attest.attest(row, record_id="stated-run", decider_key_id="gate", private_key_pem=gate, enforcing=stated)
    assert other["policy_digest"] == stated != row["policy_digest"]
    state, detail = attest.check([other], record, [row], dreg, preg)
    assert state == "failed" and "does not match the row on ['policy_digest']" in detail


@pytest.mark.parametrize("module, policy", [
    (toolgate, POLICY),
    (ratelimit, {"window_seconds": 60, "max_requests": 3}),
])
def test_a_decider_that_holds_its_policy_states_the_document_it_was_built_from(module, policy):
    held = copy.deepcopy(policy)
    decider = module.Decider(held)
    assert decider.enforcing() == digest_obj(policy)


def test_every_example_decider_built_from_a_policy_can_state_it():
    for module in (toolgate, ratelimit, classrouter, cedar, cedar_conformance, cedar_lean, opa, opa_conformance):
        assert callable(getattr(module.Decider, "enforcing", None)), module.__name__
    assert callable(getattr(cedar_lean.ConformanceDecider, "enforcing", None))


def _refused_after_two(run, decider, items):
    """Two decisions written; the third is decided and the gate is asked to write it."""
    for item in items[:2]:
        o, why, ext = decider.decide(item)
        run.decide(item, o, why, ext=ext, enforcing=decider.enforcing())
    o, why, ext = decider.decide(items[2])
    with pytest.raises(PolicyStateRefused):
        run.decide(items[2], o, why, ext=ext, enforcing=decider.enforcing())
    assert len((run.directory / "decisions.jsonl").read_text().splitlines()) == 2


def test_a_corpus_file_changed_after_it_was_checked_and_before_it_was_read_is_refused(tmp_path, monkeypatch):
    # The corpus deciders check every file's digest at construction and read a file when a decision first
    # needs it. A statement fixed at construction would vouch for bytes the decision was not made on.
    pytest.importorskip("cedarpy")
    root = tmp_path / "corpus"
    shutil.copytree(ROOT / "vendor" / "cedar-integration-tests", root)
    monkeypatch.setenv("CEDAR_DRT_ROOT", str(root))
    policy = cedar_conformance.corpus_policy(root, ["tests/decimal/1.json", "tests/decimal/2.json"], "$CEDAR_DRT_ROOT")
    decider = cedar_conformance.Decider(policy)
    assert decider.enforcing() == digest_obj(policy)  # nothing read yet, nothing to contradict
    run = Run(tmp_path / "run", decider_id=cedar_conformance.DECIDER_ID, decider_version=cedar_conformance.DECIDER_VERSION, outcomes=cedar_conformance.OUTCOMES, policy=policy)
    items = [{"test": "tests/decimal/1.json", "request": 0}, {"test": "tests/decimal/1.json", "request": 1}, {"test": "tests/decimal/2.json", "request": 0}]
    second = json.loads((root / "tests/decimal/2.json").read_text())
    with open(root / second["policies"], "a") as f:  # after the check, before the first read of this file
        f.write("\npermit(principal, action, resource);\n")
    _refused_after_two(run, decider, items)


def test_the_opa_corpus_decider_states_what_it_read(tmp_path, monkeypatch):
    src = os.environ.get("OPA_TESTDATA_ROOT")
    if not src or shutil.which("opa") is None and not os.environ.get("OPA_BIN"):
        pytest.skip("needs the opa binary and OPA's test corpus (OPA_TESTDATA_ROOT; tools/fetch_opa_testdata.py)")
    pytest.importorskip("yaml")
    root = tmp_path / "corpus"
    files = ["v1/aggregates/test-aggregates-0001.yaml", "v1/aggregates/test-aggregates-0002.yaml"]
    for f in files:
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(Path(src) / f, root / f)
    monkeypatch.setenv("OPA_TESTDATA_ROOT", str(root))
    policy = opa_conformance.corpus_policy(root, files)
    decider = opa_conformance.Decider(policy)
    assert decider.enforcing() == digest_obj(policy)
    run = Run(tmp_path / "run", decider_id=opa_conformance.DECIDER_ID, decider_version=opa_conformance.DECIDER_VERSION, outcomes=opa_conformance.OUTCOMES, policy=policy)
    items = [{"file": files[0], "case": 0}, {"file": files[0], "case": 0}, {"file": files[1], "case": 0}]
    with open(root / files[1], "a") as f:
        f.write("\n# changed after the check\n")
    _refused_after_two(run, decider, items)


@pytest.mark.skipif(shutil.which("opa") is None and not os.environ.get("OPA_BIN"), reason="needs the opa binary")
def test_the_opa_decider_states_its_policy_under_the_policys_own_names():
    # The files are stored under names the decider derives. The statement is over the document's names, or it
    # would never equal the digest the run names and every row would be refused.
    policy = json.loads((ROOT / "examples" / "opa" / "policy-store.json").read_text())
    policy["bundle"]["/somewhere/else/helpers.rego"] = "package helpers\n"
    policy["bundle"]["../up/more.rego"] = "package more\n"
    decider = opa.Decider(policy)
    assert decider.enforcing() == digest_obj(policy)
    decider.close()


@pytest.mark.skipif(shutil.which("opa") is None and not os.environ.get("OPA_BIN"), reason="needs the opa binary")
def test_a_policy_changed_under_the_engine_mid_run_is_refused_at_the_next_decision(tmp_path):
    src = Path(__file__).resolve().parents[1] / "examples" / "opa" / "out" / "toolcalls-store"
    policy = json.loads((src / "policy.json").read_text())
    inputs = [json.loads(l)["input"] for l in (src / "inputs.jsonl").read_text().splitlines()][:4]
    try:
        decider = opa.Decider(policy)
    except Exception as exc:  # an opa this decider does not drive
        pytest.skip(str(exc))
    run = Run(tmp_path / "run", decider_id=opa.DECIDER_ID, decider_version=opa.DECIDER_VERSION, outcomes=opa.OUTCOMES, policy=policy)
    for item in inputs[:2]:
        o, why, ext = decider.decide(item)
        run.decide(item, o, why, ext=ext, enforcing=decider.enforcing())
    rego = next(Path(p) for p in decider.bundle_files if p.endswith(".rego"))
    rego.write_text(rego.read_text() + '\npermit contains "p_any" if true\n')
    o, why, ext = decider.decide(inputs[2])
    with pytest.raises(PolicyStateRefused):
        run.decide(inputs[2], o, why, ext=ext, enforcing=decider.enforcing())
    assert len((tmp_path / "run" / "decisions.jsonl").read_text().splitlines()) == 2
