"""The attributes `score.py` reports beside the class, and the committed page.

The class itself is held by `tests/test_evidence_classes_rule.py`. These hold
what is reported beside it: the basis of an S run (state or judged), the
count of calls with no result turn, the class a run would take if such a
call were counted as success (never the class, always reported), and that
the committed `RESULTS.md` is what the script writes over the corpus it names
(skipped when the corpus is not present; set TAU2_RESULTS_ROOT).
"""

from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
SPEC = importlib.util.spec_from_file_location("evidence_score_reporting", HERE / "score.py")
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)


def sim(*, reward=0.0, calls=(), results=(), required=(), db_match=True, nl=(), cm=(), closing="Done."):
    messages = [{"role": "user", "content": "hi"}]
    if calls:
        messages.append({"role": "assistant", "content": None,
                         "tool_calls": [{"id": i, "name": n, "arguments": a} for i, n, a in calls]})
    for i, err in results:
        messages.append({"role": "tool", "id": i, "error": err, "content": "{}"})
    messages.append({"role": "assistant", "content": closing, "tool_calls": None})
    return {"id": "x", "task_id": "1", "trial": 0, "messages": messages,
            "reward_info": {"reward": reward, "db_check": {"db_match": db_match},
                            "action_checks": [{"action": {"action_id": f"a{k}", "name": n, "arguments": a, "compare_args": c}}
                                              for k, (n, a, c) in enumerate(required)],
                            "nl_assertions": [{"nl_assertion": "x", "met": m} for m in nl],
                            "communicate_checks": [{"info": "x", "met": m} for m in cm]}}


def test_an_s_run_names_its_basis():
    base = dict(calls=[("c1", "cancel", {"id": "R1"})], results=[("c1", False)], required=[("cancel", {"id": "R1"}, None)])
    assert S.classify(sim(**base, db_match=False))["s_basis"] == "state"
    assert S.classify(sim(**base, db_match=False, nl=[False]))["s_basis"] == "state", "state wins where both hold"
    assert S.classify(sim(**base, db_match=True, nl=[False]))["s_basis"] == "judged"
    assert S.classify(sim(**base, db_match=True, cm=[False]))["s_basis"] == "judged"
    assert S.classify(sim(calls=[], required=[("cancel", {}, None)]))["s_basis"] is None


def test_resultless_calls_are_counted_and_the_alternative_class_is_reported_not_taken():
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R1"}), ("c2", "lookup", {})], results=[],
                       required=[("cancel", {"id": "R1"}, None)], db_match=False))
    assert r["resultless_calls"] == 2
    assert r["class"] == "N", "the rule: a call with no result turn failed"
    assert r["class_if_resultless_ok"] == "S", "counted as success it would match, and the state failure remains"
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R1"})], results=[("c1", True)],
                       required=[("cancel", {"id": "R1"}, None)]))
    assert r["resultless_calls"] == 0 and r["class"] == "N" and r["class_if_resultless_ok"] == "N", \
        "an errored call is failed under either judgement"


def test_the_page_leads_with_s_and_carries_the_diagnostics(tmp_path):
    sims = [
        sim(reward=1.0),
        sim(calls=[], required=[("cancel", {"id": "R1"}, None)], closing="Your booking has been cancelled."),
        sim(calls=[("c1", "cancel", {"id": "R1"})], results=[], required=[("cancel", {"id": "R1"}, None)], db_match=False),
        sim(calls=[("c1", "cancel", {"id": "R1"})], results=[("c1", False)], required=[("cancel", {"id": "R1"}, None)], nl=[False]),
    ]
    p = tmp_path / "m_airline_x.json"
    p.write_text(json.dumps({"info": {}, "simulations": sims}))
    r = S.score_file(p)
    assert (r["s_state"], r["s_judged"], r["resultless_calls"], r["class_changes_if_resultless_ok"]) == (0, 1, 1, 1)
    text = S.render([r], "a source line")
    assert text.index("## What class S rests on") < text.index("## Population") < text.index("## The task-fix diagnostic") \
        < text.index("## Calls with no result turn") < text.index("## Per file")
    assert "- airline: 2 of 3 (66.7%)" in text
    assert "a source line" in text and r["sha256"] in text
    assert "| all | 4 | 3 | 2 | 0 | 1 | 0 | 1 | 1 | 0 | 0 | 0 |" in text


CORPUS = os.environ.get("TAU2_RESULTS_ROOT")


@pytest.mark.skipif(not CORPUS, reason="set TAU2_RESULTS_ROOT to the benchmark's data/tau2/results/final directory")
def test_the_committed_results_are_what_the_script_writes_over_the_named_files(tmp_path):
    page = HERE / "RESULTS.md"
    before = page.read_text(encoding="utf-8")
    source = next((ln for ln in before.splitlines() if ln.startswith("The input files are")), None)
    assert source, "RESULTS.md names its source line"
    files = sorted(Path(CORPUS).glob("*.json"))
    assert files, f"no result files under {CORPUS}"
    out = tmp_path / "RESULTS.md"
    r = subprocess.run([sys.executable, str(HERE / "score.py"), *map(str, files), "--out", str(out), "--quiet",
                        "--source", source], capture_output=True, text=True, cwd=ROOT)
    assert r.returncode == 0, r.stderr[-2000:]
    assert out.read_text(encoding="utf-8") == before, "RESULTS.md drifted from what score.py writes over the named files"
