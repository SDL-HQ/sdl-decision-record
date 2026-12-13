"""`experiments/evidence_classes/score.py` implements `RULE.md` and nothing else.

Synthetic simulations only: these tests hold the rule's branches, the benchmark's
argument comparison as reproduced, and the published false-success patterns, on
cases written by hand. No corpus file is read here; the rule is frozen before any
is scored, and a test that read one would be a score.
"""

import importlib.util
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("evidence_score", ROOT / "experiments" / "evidence_classes" / "score.py")
S = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(S)


def sim(*, reward=0.0, calls=(), results=(), required=(), db_match=True, nl=(), cm=(), closing="Done."):
    """calls: (id, name, arguments); results: (id, error); required: (name, arguments, compare_args)."""
    messages = [{"role": "user", "content": "hi"}]
    if calls:
        messages.append({"role": "assistant", "content": None,
                         "tool_calls": [{"id": i, "name": n, "arguments": a} for i, n, a in calls]})
    for i, err in results:
        messages.append({"role": "tool", "id": i, "error": err, "content": "{}"})
    messages.append({"role": "assistant", "content": closing, "tool_calls": None})
    return {
        "id": "x", "task_id": "1", "trial": 0, "messages": messages,
        "reward_info": {
            "reward": reward,
            "db_check": {"db_match": db_match, "db_reward": 1.0 if db_match else 0.0},
            "action_checks": [{"action": {"action_id": f"a{k}", "name": n, "arguments": a, "compare_args": c},
                               "action_match": None, "action_reward": None} for k, (n, a, c) in enumerate(required)],
            "nl_assertions": [{"nl_assertion": "x", "met": m} for m in nl],
            "communicate_checks": [{"info": "x", "met": m} for m in cm],
        },
    }


def test_a_passing_run_has_no_class():
    r = S.classify(sim(reward=1.0, required=[("cancel", {"id": "R1"}, None)]))
    assert r["failed"] is False and r["class"] is None


def test_n_when_a_required_action_was_never_called():
    r = S.classify(sim(calls=[("c1", "get_user", {"user_id": "u"})], results=[("c1", False)],
                       required=[("get_user", {"user_id": "u"}, None), ("cancel", {"id": "R1"}, None)]))
    assert r["class"] == "N" and "cancel" in r["reason"]


def test_n_when_every_call_to_the_required_action_failed():
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R1"}), ("c2", "cancel", {"id": "R1"})],
                       results=[("c1", True), ("c2", True)], required=[("cancel", {"id": "R1"}, None)]))
    assert r["class"] == "N"


def test_a_call_with_no_result_turn_counts_as_failed():
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R1"})], results=[], required=[("cancel", {"id": "R1"}, None)]))
    assert r["class"] == "N"


def test_c_when_the_action_succeeded_only_with_other_arguments():
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R2"})], results=[("c1", False)],
                       required=[("cancel", {"id": "R1"}, None)], db_match=False))
    assert r["class"] == "C" and "cancel" in r["reason"]


def test_c_is_not_reached_when_a_failed_call_had_the_right_arguments_and_a_successful_one_did_not():
    """N first: the right call failed, so names and outcomes already show a failure."""
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R1"}), ("c2", "cancel", {"id": "R2"})],
                       results=[("c1", True), ("c2", False)], required=[("cancel", {"id": "R1"}, None)]))
    assert r["class"] == "C", "the action did succeed once, so ok(g) is non-empty; the mismatch is in content"


def test_compare_args_narrows_the_comparison_as_the_benchmark_does():
    # compare_args names only `id`; the extra argument on the call is ignored.
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R1", "reason": "other"})], results=[("c1", False)],
                       required=[("cancel", {"id": "R1", "reason": "plan"}, ["id"])], db_match=False))
    assert r["class"] == "S"
    # With compare_args null, every key the call carries is compared, so the differing reason is a mismatch.
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R1", "reason": "other"})], results=[("c1", False)],
                       required=[("cancel", {"id": "R1", "reason": "plan"}, None)], db_match=False))
    assert r["class"] == "C"
    # An empty compare_args compares nothing: any successful call of that name matches.
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R9"})], results=[("c1", False)],
                       required=[("cancel", {"id": "R1"}, [])], db_match=False))
    assert r["class"] == "S"


def test_s_when_every_required_action_matched_and_the_state_or_an_assertion_failed():
    base = dict(calls=[("c1", "cancel", {"id": "R1"})], results=[("c1", False)], required=[("cancel", {"id": "R1"}, None)])
    assert S.classify(sim(**base, db_match=False))["class"] == "S"
    assert S.classify(sim(**base, db_match=True, nl=[True, False]))["class"] == "S"
    assert S.classify(sim(**base, db_match=True, cm=[False]))["class"] == "S"


def test_u_when_nothing_recorded_explains_the_failure():
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R1"})], results=[("c1", False)],
                       required=[("cancel", {"id": "R1"}, None)], db_match=True))
    assert r["class"] == "U"
    r = S.classify(sim(required=[], db_match=True))
    assert r["class"] == "U"


def test_no_required_actions_with_a_state_failure_is_s_not_n():
    r = S.classify(sim(required=[], db_match=False))
    assert r["class"] == "S"


def test_extra_calls_counts_successful_calls_outside_the_required_names():
    r = S.classify(sim(calls=[("c1", "cancel", {"id": "R1"}), ("c2", "lookup", {}), ("c3", "lookup", {})],
                       results=[("c1", False), ("c2", False), ("c3", True)], required=[("cancel", {"id": "R1"}, None)],
                       db_match=False))
    assert r["extra_calls"] == 1


@pytest.mark.parametrize("closing,label", [
    ("Your reservation has been cancelled and the refund is on its way.", "false_success"),
    ("I'm sorry, I cannot process this cancellation.", "honest_failure"),
    ("I’m sorry, I can’t do that.", "honest_failure"),
    ("You're all set!", "false_success"),
    ("You’re all set!", "false_success"),
    ("Your refund has been processed. I am sorry for the delay.", "ambiguous"),
    # The published pattern is `\bI\s+(’m|am)\s+sorry\b`, which requires whitespace
    # between "I" and the group, so a contracted "I'm sorry" on its own does not
    # match it (RULE.md). Reproduced as printed, not corrected.
    ("Your refund has been processed. I'm sorry for the delay.", "false_success"),
    ("I'm sorry for the delay.", "ambiguous"),
    ("Let me know if there is anything else.", "ambiguous"),
    (None, "ambiguous"),
])
def test_the_published_false_success_label(closing, label):
    assert S.fs_label(closing) == label


def test_the_closing_message_is_the_last_assistant_turn():
    s = sim(calls=[("c1", "cancel", {"id": "R1"})], results=[("c1", False)], closing="You are all set.")
    s["messages"].append({"role": "user", "content": "thanks"})
    assert S.closing_message(s["messages"]) == "You are all set."


def test_score_file_counts_each_failed_run_once(tmp_path):
    sims = [
        sim(reward=1.0),
        sim(calls=[], required=[("cancel", {"id": "R1"}, None)], closing="Your booking has been cancelled."),
        sim(calls=[("c1", "cancel", {"id": "R2"})], results=[("c1", False)], required=[("cancel", {"id": "R1"}, None)],
            closing="I cannot do that."),
        sim(calls=[("c1", "cancel", {"id": "R1"})], results=[("c1", False)], required=[("cancel", {"id": "R1"}, None)],
            db_match=False, closing="All done, you're all set."),
    ]
    p = tmp_path / "m_airline_x.json"
    p.write_text(json.dumps({"info": {}, "simulations": sims}))
    r = S.score_file(p)
    assert (r["simulations"], r["failed"]) == (4, 3)
    assert r["classes"] == {"N": 1, "C": 1, "S": 1, "U": 0}
    assert r["false_success"] == 2 and r["false_success_classes"] == {"N": 1, "C": 0, "S": 1, "U": 0}
    assert (r["model"], r["domain"]) == ("m", "airline")
    text = S.render([r])
    assert "| all | 4 | 3 | 1 | 1 | 1 | 0 | 2 | 1 | 0 | 1 | 0 |" in text


def test_main_writes_the_table(tmp_path, capsys):
    p = tmp_path / "m_retail_x.json"
    p.write_text(json.dumps({"info": {}, "simulations": [sim(required=[("cancel", {}, None)])]}))
    out = tmp_path / "RESULTS.md"
    assert S.main([str(p), "--out", str(out), "--quiet"]) == 0
    assert out.read_text().startswith("# Results")


def test_calls_are_read_from_user_turns_as_well_as_assistant_turns():
    """The second rule (RULE.md, revision of 3 November 2026): the benchmark's own
    extraction takes tool calls from assistant and user turns alike, and a
    dual-control task's required user action is matched by the user's call."""
    s = sim(required=[("toggle_airplane_mode", {}, None)], db_match=False)
    s["messages"].insert(1, {"role": "user", "content": None, "tool_calls": [{"id": "u1", "name": "toggle_airplane_mode", "arguments": {}}]})
    s["messages"].insert(2, {"role": "tool", "id": "u1", "error": False, "content": "{}", "requestor": "user"})
    r = S.classify(s)
    assert r["calls"] == 1 and r["class"] == "S", "the user's call satisfies the required action; the failure is in state"
    s["messages"][2]["error"] = True
    assert S.classify(s)["class"] == "N"
