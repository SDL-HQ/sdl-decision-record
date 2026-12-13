"""An engine message keeps its end, and a run in which nothing was evaluated says so.

Both come from running a policy set from outside this tree through the Cedar
emitter. Its entities named a type its schema did not declare, so the engine
refused every request. The rows kept the first 200 characters of the engine's
message, which were the entities repeated back, and lost the sentence naming
the fault. The emitter printed the usual count and exited 0.
"""

import json
import subprocess
import sys
from pathlib import Path

import pytest

cedarpy = pytest.importorskip("cedarpy")

ROOT = Path(__file__).resolve().parents[1]
KEY = ROOT / "examples" / "keys" / "example-signing-key.pem"

from emitters import cedar  # noqa: E402

SCHEMA = "entity User in [Group]; entity Group; entity Doc; action read appliesTo { principal: User, resource: Doc, context: {} };"
POLICIES = "permit(principal, action, resource) when { principal in Group::\"readers\" };"
#: Enough well-formed entities that the engine's echo of them is longer than a row keeps.
GROUPS = [{"uid": {"type": "Group", "id": f"g{i:03d}"}, "attrs": {}, "parents": []} for i in range(40)]
READERS = {"uid": {"type": "Group", "id": "readers"}, "attrs": {}, "parents": []}
ALICE = {"uid": {"type": "User", "id": "alice"}, "attrs": {}, "parents": [{"type": "Group", "id": "readers"}]}
UNDECLARED = {"uid": {"type": "Organisation", "id": "acme"}, "attrs": {}, "parents": []}
REQUEST = {"principal": {"type": "User", "id": "alice"}, "action": {"type": "Action", "id": "read"},
           "resource": {"type": "Doc", "id": "d1"}, "context": {}, "entities": []}


def _policy(store):
    return {"engine": "cedar", "schema": SCHEMA, "policies": POLICIES, "canonicalise": "none", "entities": "store", "store": store}


def _emit(tmp_path, store, n=3):
    (tmp_path / "policy.json").write_text(json.dumps(_policy(store)))
    (tmp_path / "inputs.jsonl").write_text("".join(json.dumps({"input": REQUEST, "ts": "2026-12-10T00:00:00Z"}) + "\n" for _ in range(n)))
    return subprocess.run(
        [sys.executable, "-m", "emitters.cedar", "--policy", str(tmp_path / "policy.json"), "--inputs", str(tmp_path / "inputs.jsonl"),
         "--out", str(tmp_path / "out"), "--key", str(KEY), "--key-id", "example-2026-10", "--record-id", "t", "--issued-at", "2026-12-10T00:00:00Z"],
        cwd=ROOT, capture_output=True, text=True)


def test_the_control_the_store_without_the_undeclared_type_is_decided():
    outcome, reason, ext = cedar.Decider(_policy(GROUPS + [READERS, ALICE])).decide(REQUEST)
    assert (outcome, ext) == ("ALLOW", None), (outcome, reason, ext)


def test_a_long_engine_message_keeps_the_sentence_that_names_the_fault():
    outcome, reason, ext = cedar.Decider(_policy(GROUPS + [READERS, ALICE, UNDECLARED])).decide(REQUEST)
    assert (outcome, reason) == ("DENY", "request-invalid")
    (message,) = ext["errors"]
    assert len(message) == cedar.MESSAGE_LIMIT, len(message)
    assert "Organisation" in message and "not declared in the schema" in message, message


def test_a_short_engine_message_is_kept_whole():
    assert cedar.end_of("x" * cedar.MESSAGE_LIMIT) == "x" * cedar.MESSAGE_LIMIT
    assert cedar.end_of("a" + "x" * cedar.MESSAGE_LIMIT).startswith("...x")


def test_a_run_in_which_the_engine_evaluated_nothing_says_so_and_still_writes_the_record(tmp_path):
    p = _emit(tmp_path, GROUPS + [READERS, ALICE, UNDECLARED])
    assert p.returncode == 0, p.stderr
    assert "wrote" in p.stdout and (tmp_path / "out" / "record.json").exists()
    assert "all 3 decisions are request-invalid" in p.stderr, p.stderr


def test_a_run_the_engine_evaluated_says_nothing_more(tmp_path):
    p = _emit(tmp_path, GROUPS + [READERS, ALICE])
    assert p.returncode == 0 and p.stderr == "", p.stderr


def test_a_folder_that_exists_is_refused_with_the_producers_own_code(tmp_path):
    """Found by running the same command twice. It was a traceback and exit 1."""
    assert _emit(tmp_path, GROUPS + [READERS, ALICE]).returncode == 0
    before = sorted(p.name for p in (tmp_path / "out").iterdir())
    p = _emit(tmp_path, GROUPS + [READERS, ALICE])
    assert p.returncode == 2, (p.returncode, p.stderr)
    assert "exists" in p.stderr and "Traceback" not in p.stderr, p.stderr
    assert sorted(q.name for q in (tmp_path / "out").iterdir()) == before
