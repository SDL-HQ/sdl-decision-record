"""A property's state is never what a branch falls through to.

On 24 November 2026 a containment guard was added to `_prior_row_references`,
returning `(None, "the prior record names ledger ... and it is not a file beside
it")`. The function's three states are established, unknown and failed; None was
outside that contract, and the caller dispatched

    if state == "failed": ...
    elif state == "unknown": ...
    else: report.add("stream", "established", ...)

so the new state fell through to `else` and read as a pass. **A FAILED record
then verified ESTABLISHED at exit 0**, with the guard's own message spliced into
the OK line. Making the prior's `decisions.jsonl` a symlink flipped an otherwise
identical record from `VERDICT: FAILED` to `VERDICT: ESTABLISHED`.

That is the one thing a verdict must never do, and it was reachable because a
state was a default. Both dispatches in the stream section now name
`established` and fail closed on anything they do not recognise, so a state
added to a helper later cannot become a pass.

The two tests below are different claims and both are needed: the first is that
this helper returns a state, the second is that the caller cannot turn a state
it does not know into an established property. Fixing only the first leaves the
next helper free to do the same thing.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import dr.verify as verify_mod  # noqa: E402

from conftest import build_run, read_record, states, verify  # noqa: E402


def test_a_prior_ledger_that_is_not_a_file_beside_it_is_a_state(tmp_path, keys):
    """Broken, this returns None and the caller reads it as established."""
    prior_dir = tmp_path / "prior"
    build_run(prior_dir, keys, record_id="p1")
    prior = read_record(prior_dir)

    real = prior_dir / "decisions.jsonl"
    moved = prior_dir / "rows-elsewhere.jsonl"
    real.rename(moved)
    real.symlink_to(moved)

    rows = [{"seq": 1, "ext": {"prior_row": "sha256:" + "f" * 64}}]
    state, detail = verify_mod._prior_row_references(rows, prior, prior_dir / "record.json")
    assert state in ("established", "unknown", "failed"), state
    assert state == "failed", (state, detail)
    assert "not a file beside it" in detail


@pytest.mark.parametrize("rogue", [None, "", "ok", "pass", "n/a", 0, True])
def test_a_state_the_stream_dispatch_does_not_know_is_never_established(tmp_path, keys, monkeypatch, rogue):
    """The caller's side of it, which is the half that made the verdict wrong.

    Both records are real stream records, seq 1 and seq 2, because over a
    non-stream record the `stream` property is n/a and the dispatch is never
    reached -- so an earlier version of this test passed on every rogue state
    without executing the branch it is about. It did, before this comment.
    """
    prior_dir = tmp_path / "prior"
    build_run(prior_dir, keys, record_id="p1",
              stream={"stream_id": "t", "seq": 1, "prev_record_hash": None, "first_decision": 1})
    prior = read_record(prior_dir)

    run = build_run(tmp_path / "run", keys, record_id="p2",
                    stream={"stream_id": "t", "seq": 2,
                            "prev_record_hash": prior["payload_hash"], "first_decision": 6})

    # The dispatch is reached only when link_check establishes: check that first,
    # so a rogue state cannot be "not established" merely because nothing ran.
    baseline = verify_mod.verify_directory(run, keys["registry"],
                                           prior_record=prior_dir / "record.json")
    assert states(baseline)["stream"] == "established", states(baseline)["stream"]

    monkeypatch.setattr(verify_mod, "_prior_row_references",
                        lambda *a, **k: (rogue, "a state this dispatch does not know"))
    # Not "anything but established": that passed while the dispatch reported a
    # fault of ours as `stream: failed`, which blames the record for a helper of
    # ours returning something nobody planned for. The state a helper gives that
    # is not one of the three is this verifier's fault, so it raises and the
    # command exits 3.
    with pytest.raises(verify_mod.VerifierFault) as e:
        verify_mod.verify_directory(run, keys["registry"],
                                    prior_record=prior_dir / "record.json")
    assert repr(rogue) in str(e.value), str(e.value)
    assert not isinstance(e.value, ValueError), (
        "a verifier fault that is a ValueError is caught by a per-property "
        "handler and reported as the document's defect")


def test_a_rogue_state_exits_three_and_not_with_a_verdict(tmp_path, keys, monkeypatch):
    """What a reader sees. Exit 2 is FAILED, which is a statement about the
    record; exit 3 is ours. The verdict codes are 0, 1 and 2, so a fault must
    not land on any of them."""
    import subprocess
    import sys

    prior_dir = tmp_path / "prior"
    build_run(prior_dir, keys, record_id="p1",
              stream={"stream_id": "t", "seq": 1, "prev_record_hash": None, "first_decision": 1})
    prior = read_record(prior_dir)
    run = build_run(tmp_path / "run", keys, record_id="p2",
                    stream={"stream_id": "t", "seq": 2,
                            "prev_record_hash": prior["payload_hash"], "first_decision": 6})
    probe = tmp_path / "probe.py"
    probe.write_text(
        "import sys\n"
        f"sys.path.insert(0, {str(ROOT)!r})\n"
        "import dr.verify as v\n"
        "v._prior_row_references = lambda *a, **k: ('a state nobody planned for', 'x')\n"
        f"raise SystemExit(v.main([{str(run)!r}, '--registry', {str(keys['registry'])!r},\n"
        f"                         '--prior', {str(prior_dir / 'record.json')!r}]))\n",
        encoding="utf-8")
    out = subprocess.run([sys.executable, str(probe)], capture_output=True, text=True)
    assert out.returncode == 3, (out.returncode, out.stdout, out.stderr)
    assert "VERIFIER ERROR" in out.stderr, out.stderr


def test_an_ordinary_run_is_unaffected(tmp_path, keys):
    """The other side of the line: a record that is not part of a stream still
    reports stream n/a and verifies."""
    run = build_run(tmp_path / "run", keys)
    report = verify(run, keys)
    assert states(report)["stream"] == "n/a"
    assert "VERDICT: ESTABLISHED" in report.to_text(run)
