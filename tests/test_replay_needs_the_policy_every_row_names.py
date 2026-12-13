"""Replay re-decides rows under the one policy a record retains, so it says
nothing about a row that names another.

A record states the digest of every policy its rows ran under, and a row
carries the digest of its own. A record retains one `policy.json`. The
verifier compares that file with the rows when they carry one policy digest
(SPEC 8) and, when they carry more, compared nothing and went on: `retained`
said "policy matches the rows", and replay built one decider from the file and
re-decided every row with it.

Review of 30 November 2026, on 3c31b0c. The shipped Cedar record with half its
rows re-chained to name a policy nobody retained, and re-signed:

    $ python3 -m dr.verify <record> --registry ... --replay emitters.cedar
      OK      retained   ... inputs match the rows, policy matches the rows
      OK      replay     re-deciding all 40 retained inputs ... reproduced every
                         outcome and reason
    VERDICT: ESTABLISHED                                          exit 0

The same on the public tree. The outcomes are reproduced, under a policy that
twenty of the rows do not name, which shows nothing about those twenty.

Now replay is unknown for such a record and says why, and `retained` says the
policy was not compared. The record is not failed for it: its chain, its
signature and its files are what they were. What it does not have is a replay.

The second review of the same day, on 1d79941: the fix counted the digests in
the record's own list. `decisions` compares that list with the rows and fails
the record when they differ, and replay then went by the list: rows carrying
two digests under a record that lists one were replayed, and `replay` read
established beside `decisions` failed. The count is taken from the rows.

Breaking this: in `dr/verify.py` let `_replay` go on when the rows carry more
than one policy digest, or count the digests the record lists.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from conftest import build_run, resign  # noqa: E402
from dr import derive  # noqa: E402
from dr.canonical import digest_obj  # noqa: E402
from dr.rows import GENESIS, row_hash  # noqa: E402
from dr.verify import verify_directory  # noqa: E402


def _half_the_rows_name_another_policy(d: Path, pem: bytes) -> int:
    """Re-chain the ledger with the second half of the rows carrying the digest
    of a policy that is not retained, and re-sign: what a producer who had
    changed policy mid-run and kept the first would have written."""
    ledger = d / "decisions.jsonl"
    rows = [json.loads(l) for l in ledger.read_text().splitlines() if l.strip()]
    other = digest_obj({"a policy": "that nobody retained"})
    prev = GENESIS
    for i, row in enumerate(rows):
        if i >= len(rows) // 2:
            row["policy_digest"] = other
        row["prev_hash"] = prev
        row["row_hash"] = prev = row_hash(prev, row)
    ledger.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    derived = derive.derive_all(rows)

    def over_these_rows(record):
        record["ledger"]["terminal_hash"] = prev
        record["counts"], record["policy_digests"] = derived["counts"], derived["policy_digests"]

    resign(d, pem, over_these_rows)
    return len(rows)


def _states(report):
    return {p["property"]: (p["state"], p["detail"]) for p in report.properties}


def test_a_record_whose_rows_name_one_policy_is_replayed(tmp_path, keys):
    """The premise: the record this file changes is one replay establishes."""
    d = build_run(tmp_path / "run", keys)
    report = verify_directory(d, keys["registry"], replay_module="emitters.toolgate")
    states = _states(report)
    assert report.verdict == 0, states
    assert states["replay"][0] == "established"
    assert "policy matches the rows" in states["retained"][1]


def test_rows_that_name_a_policy_not_retained_are_not_replayed_under_the_one_that_is(tmp_path, keys):
    d = build_run(tmp_path / "run", keys)
    n = _half_the_rows_name_another_policy(d, keys["pem"])
    assert n >= 4
    report = verify_directory(d, keys["registry"], replay_module="emitters.toolgate")
    states = _states(report)
    # Nothing about the record is failed: it chains, it is signed, its files are its own.
    assert not [k for k, (state, _) in states.items() if state == "failed"], states
    assert states["chain"][0] == "established" and states["decisions"][0] == "established", states
    # `retained` does not say it compared what it did not.
    assert states["retained"][0] == "established", states["retained"]
    assert "policy matches the rows" not in states["retained"][1], states["retained"]
    assert "policy not compared with the rows, which carry 2 policy digests" in states["retained"][1], states["retained"]
    # And replay is not established on rows it has no policy for.
    assert states["replay"][0] == "unknown", states["replay"]
    assert "2 policy digests" in states["replay"][1] and "nothing was replayed" in states["replay"][1], states["replay"]
    assert report.verdict == 1


def test_without_replay_asked_the_same_record_is_what_it_was(tmp_path, keys):
    """The change is to replay. A reader who does not ask for one sees the
    record's other properties as before."""
    d = build_run(tmp_path / "run", keys)
    _half_the_rows_name_another_policy(d, keys["pem"])
    report = verify_directory(d, keys["registry"])
    states = _states(report)
    assert states["replay"][0] == "n/a", states["replay"]
    assert not [k for k, (state, _) in states.items() if state == "failed"], states


def test_the_policies_are_counted_from_the_rows_and_not_from_the_records_list(tmp_path, keys):
    """The rows carry two digests and the record lists the one it retains. The
    record is failed, on `decisions`, and that is not a reason to replay it."""
    d = build_run(tmp_path / "run", keys)
    _half_the_rows_name_another_policy(d, keys["pem"])
    kept = digest_obj(json.loads((d / "policy.json").read_text()))
    resign(d, keys["pem"], lambda record: record.__setitem__("policy_digests", [kept]))
    report = verify_directory(d, keys["registry"], replay_module="emitters.toolgate")
    states = _states(report)
    assert states["decisions"][0] == "failed" and "policy_digests" in states["decisions"][1], states["decisions"]
    assert "policy matches the rows" not in states["retained"][1], states["retained"]
    assert states["replay"][0] == "unknown" and "nothing was replayed" in states["replay"][1], states["replay"]
    assert report.verdict == 2


def test_replay_does_not_go_by_a_summary_the_rows_contradict(tmp_path, keys):
    """The same class from its other end. Replay takes the decider it must be
    from the record, and `decisions` is what holds the record's account of its
    rows to the rows. A record whose count of decisions is wrong is failed
    there, and was replayed and read established beside it."""
    d = build_run(tmp_path / "run", keys)

    def one_more(record):
        record["counts"]["decisions"] += 1

    resign(d, keys["pem"], one_more)
    report = verify_directory(d, keys["registry"], replay_module="emitters.toolgate")
    states = _states(report)
    assert states["decisions"][0] == "failed", states["decisions"]
    assert states["replay"][0] == "unknown" and "decisions failed" in states["replay"][1], states["replay"]
