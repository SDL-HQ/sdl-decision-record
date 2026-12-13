"""`tools/cedar_engine_drift.py merge` never rewrites an evidence file a record may name, and an engine that raises is counted.

A file under `examples/cedar/conformance/` is named by a signed record through
its digest (`decider.established_versions[].evidence`, SPEC §8), and that digest
covers the file's timing fields. A merge that rewrote the file from a later run
with the same figures would change the digest and the record would no longer be
supported by the evidence it names. So `merge` keeps the committed file when a
re-run reports the same figures, and refuses when it does not.

An engine that raises a Python exception from `is_authorized` instead of
answering has given no outcome, no reason and no diagnostic. `run_corpus`
counts it in its own figure rather than stopping, and the request is in none
of the other figures.

Breaking this: let `merge` write the evidence file unconditionally; or let
`run_corpus` propagate the exception, or count a raised request as agreed.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import cedar_engine_drift as D  # noqa: E402
from tools import cedar_conformance as C  # noqa: E402


def _run(engine: str, **corpus) -> dict:
    fc = {"corpus": "c", "pin": "p", "engine": engine, "tests": 1, "requests": 2, "agree_decision_reason_and_error_presence": 2, "disagree": 0,
          "of_which_reason_differs": 0, "of_which_error_presence_differs": 0, "of_which_without_engine_error": 0,
          "allow_where_corpus_expects_deny": 0, "deny_where_corpus_expects_allow": 0, "by_outcome": {"ALLOW": 2}, "disagreement_error_kinds": [],
          "disagreements_without_engine_error": [], "corpus_files_digested": 1, "seconds": 1.0, "generated_utc": "2026-01-01T00:00:00Z"}
    fc.update(corpus)
    return {"engine": engine, "full_corpus": fc,
            "verifier_on_sample_record": {"exit": 1, "verdict": "NOT ESTABLISHED", "replay_state": "unknown"},
            "forced_recomputation_on_sample_record": {"rows": 1, "rows_differ": 0, "flips": {"ALLOW->DENY": 0, "DENY->ALLOW": 0, "reason-only": 0}}}


@pytest.fixture
def dirs(tmp_path, monkeypatch):
    ev = tmp_path / "conformance"
    ev.mkdir()
    monkeypatch.setattr(D, "EVIDENCE_DIR", ev)
    monkeypatch.setattr(D, "MERGED", tmp_path / "merged.json")
    return ev, tmp_path / "merged.json"


def test_a_rerun_with_the_same_figures_leaves_the_committed_file_byte_for_byte(dirs, tmp_path):
    ev, merged = dirs
    committed = ev / "cedarpy-9.9.9.json"
    body = _run("cedarpy-9.9.9")["full_corpus"]
    body["generated_utc"] = "2025-06-01T00:00:00Z"
    committed.write_text(json.dumps(body, indent=1, sort_keys=True) + "\n")
    before = committed.read_bytes()
    f = tmp_path / "rerun.json"
    f.write_text(json.dumps(_run("cedarpy-9.9.9", seconds=77.0, generated_utc="2026-11-03T00:00:00Z")))
    assert D.cmd_merge([str(f)]) == 0
    assert committed.read_bytes() == before
    m = json.loads(merged.read_text())
    assert m["runs"][0]["full_corpus"]["generated_utc"] == "2025-06-01T00:00:00Z"
    assert m["reran_with_same_figures"] == [{"engine": "cedarpy-9.9.9", "committed_generated_utc": "2025-06-01T00:00:00Z",
                                            "rerun_generated_utc": "2026-11-03T00:00:00Z", "same_figures": True}]


def test_a_rerun_with_different_figures_is_refused_and_writes_nothing(dirs, tmp_path, capsys):
    ev, merged = dirs
    committed = ev / "cedarpy-9.9.9.json"
    committed.write_text(json.dumps(_run("cedarpy-9.9.9")["full_corpus"], indent=1, sort_keys=True) + "\n")
    before = committed.read_bytes()
    f = tmp_path / "rerun.json"
    f.write_text(json.dumps(_run("cedarpy-9.9.9", agree_decision_reason_and_error_presence=1, disagree=1)))
    assert D.cmd_merge([str(f)]) == 1
    assert committed.read_bytes() == before and not merged.exists()
    assert "not overwritten" in capsys.readouterr().err


def test_an_older_file_with_a_sample_is_the_same_measurement_as_a_run_with_the_full_list():
    old = _run("cedarpy-0.4.1")["full_corpus"]
    old.pop("disagreements_without_engine_error")
    old["disagreements_without_engine_error_sample"] = [{"test": "t", "request": 0}]
    old["of_which_without_engine_error"] = 1
    new = _run("cedarpy-0.4.1", of_which_without_engine_error=1, disagreements_without_engine_error=[{"test": "t", "request": 0}])["full_corpus"]
    assert D.same_measurement(old, new)
    assert D.silent_cases(old) == ([{"test": "t", "request": 0}], True)
    old["of_which_without_engine_error"] = 7
    assert D.silent_cases(old) == ([{"test": "t", "request": 0}], False)


def test_an_engine_that_raises_is_counted_and_in_no_other_figure(tmp_path, monkeypatch):
    root = tmp_path
    (root / "corpus-tests").mkdir()
    t = root / "corpus-tests" / "a.json"
    t.write_text(json.dumps({"policies": "a.cedar", "entities": "a.entities.json", "schema": "a.cedarschema",
                             "requests": [{"decision": "Allow", "reason": ["policy0"]}, {"decision": "Deny", "reason": []}, {"decision": "Allow", "reason": ["policy0"]}]}))

    class Raising:
        def __init__(self, policy):
            self.n = 0

        def decide(self, item):
            self.n += 1
            if self.n == 2:
                raise ValueError("Errors: ")
            return ("ALLOW", "policy0", {"errors": [], "expected_errors": 0, "description": ""})

    monkeypatch.setattr(C.CC, "Decider", Raising)
    monkeypatch.setattr(C.CC, "corpus_policy", lambda root, tests: {"files": {}})
    monkeypatch.setattr(C.CC, "DECIDER_VERSION", "cedarpy-0.0.0")
    out = C.run_corpus(root, ["corpus-tests/a.json"])
    assert out["requests"] == 3 and out["raised"] == 1 and list(map(list, out["raised_kinds"])) == [["ValueError: Errors: ", 1]]
    assert out["agree_decision_reason_and_error_presence"] == 2 and out["disagree"] == 0
    assert sum(out["by_outcome"].values()) == 2


def test_a_run_that_raises_nowhere_carries_no_raised_key(tmp_path, monkeypatch):
    root = tmp_path
    (root / "corpus-tests").mkdir()
    (root / "corpus-tests" / "a.json").write_text(json.dumps({"requests": [{"decision": "Allow", "reason": ["policy0"]}]}))

    class Fine:
        def __init__(self, policy):
            pass

        def decide(self, item):
            return ("ALLOW", "policy0", {"errors": [], "expected_errors": 0, "description": ""})

    monkeypatch.setattr(C.CC, "Decider", Fine)
    monkeypatch.setattr(C.CC, "corpus_policy", lambda root, tests: {"files": {}})
    out = C.run_corpus(root, ["corpus-tests/a.json"])
    assert "raised" not in out and "raised_kinds" not in out and out["requests"] == 1
