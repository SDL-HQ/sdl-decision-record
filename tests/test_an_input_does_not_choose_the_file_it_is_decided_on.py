"""A corpus decider decides only on files its policy names.

The corpus deciders take a pointer as input, `{test, request}` or
`{file, case}`, and read the corpus file it names. The policy names every
corpus file by digest and construction checks them all, but the pointer was
joined to the corpus root and read without asking whether the policy named
it. An input is not the policy. On replay the inputs are the record's, so a
record's retained input chose a file on the reader's machine, by any relative
path, and the decision was made on something no digest in the policy covers.

Breaking this: read `self.root / rel` without checking `rel` is in the
policy's `files`.
"""

from __future__ import annotations

import os
import shutil
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dr.emit import Run  # noqa: E402
from dr.verify import NOT_ESTABLISHED, verify_directory  # noqa: E402
from emitters import cedar_conformance, opa_conformance  # noqa: E402

from conftest import states  # noqa: E402

KEY = ROOT / "examples" / "keys" / "example-signing-key.pem"
REGISTRY = ROOT / "examples" / "keys" / "registry.json"
NAMED, UNNAMED = "tests/decimal/1.json", "tests/decimal/2.json"


@pytest.fixture
def corpus(tmp_path):
    root = tmp_path / "corpus"
    shutil.copytree(ROOT / "vendor" / "cedar-integration-tests", root)
    (tmp_path / "outside.json").write_text((root / UNNAMED).read_text())
    return root


def test_the_cedar_corpus_decider_refuses_a_file_its_policy_does_not_name(corpus, monkeypatch):
    pytest.importorskip("cedarpy")
    monkeypatch.setenv("CEDAR_DRT_ROOT", str(corpus))
    policy = cedar_conformance.corpus_policy(corpus, [NAMED], "$CEDAR_DRT_ROOT")
    decider = cedar_conformance.Decider(policy)
    assert decider.decide({"test": NAMED, "request": 0})[0] in cedar_conformance.OUTCOMES
    for pointer in (UNNAMED, "../outside.json", str(corpus.parent / "outside.json")):
        with pytest.raises(ValueError, match="does not name corpus file"):
            decider.decide({"test": pointer, "request": 0})


def test_replay_of_a_record_whose_input_points_outside_its_policy_is_unknown(corpus):
    pytest.importorskip("cedarpy")
    policy = cedar_conformance.corpus_policy(corpus, [NAMED])
    d = corpus.parent / "run"
    run = Run(d, decider_id=cedar_conformance.DECIDER_ID, decider_version=cedar_conformance.DECIDER_VERSION, outcomes=cedar_conformance.OUTCOMES, policy=policy,
              record_id="points-outside", signing_key_id="example-2026-10", private_key_pem=KEY.read_bytes())
    run.decide({"test": "../outside.json", "request": 0}, "ALLOW", "policy0", ts="2026-10-21T00:00:00Z")  # the producer's word; no decider was asked
    run.close(issued_at="2026-10-21T01:00:00Z")
    report = verify_directory(d, REGISTRY, replay_module="emitters.cedar_conformance")
    assert states(report)["replay"] == "unknown" and report.verdict == NOT_ESTABLISHED


def test_the_opa_corpus_decider_refuses_a_file_its_policy_does_not_name(tmp_path, monkeypatch):
    src = os.environ.get("OPA_TESTDATA_ROOT")
    if not src or (shutil.which("opa") is None and not os.environ.get("OPA_BIN")):
        pytest.skip("needs the opa binary and OPA's test corpus (OPA_TESTDATA_ROOT; tools/fetch_opa_testdata.py)")
    pytest.importorskip("yaml")
    root = tmp_path / "corpus"
    named, unnamed = "v1/aggregates/test-aggregates-0001.yaml", "v1/aggregates/test-aggregates-0002.yaml"
    for f in (named, unnamed):
        (root / f).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy(Path(src) / f, root / f)
    monkeypatch.setenv("OPA_TESTDATA_ROOT", str(root))
    decider = opa_conformance.Decider(opa_conformance.corpus_policy(root, [named]))
    assert decider.decide({"file": named, "case": 0})[0] in opa_conformance.OUTCOMES
    with pytest.raises(ValueError, match="does not name corpus file"):
        decider.decide({"file": unnamed, "case": 0})
    decider.close()



def test_a_policy_does_not_choose_which_variable_of_this_machine_is_read(monkeypatch):
    # A policy may say its corpus is wherever one named variable says. A policy that could name any variable had
    # the machine replaying it read that variable and print its value in the refusal.
    monkeypatch.setenv("A_SECRET_OF_THE_READERS", "/the/value/of/a/secret")
    for module in (cedar_conformance, opa_conformance):
        if module is cedar_conformance and cedar_conformance.cedarpy is None:
            continue  # without its engine this decider refuses before it looks at the policy, and reads nothing
        with pytest.raises(ValueError) as e:
            module.Decider({"corpus": "cedar-integration-tests" if module is cedar_conformance else "opa-test-cases",
                            "root": "$A_SECRET_OF_THE_READERS", "files": {"x": "sha256:" + "0" * 64}})
        assert "this corpus is read under" in str(e.value) and "/the/value/of/a/secret" not in str(e.value), module.__name__
