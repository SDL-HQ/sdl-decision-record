"""examples/cedar/drt-results.json is a capture: the tool writes the same bytes for the same run.

tools/cedar_conformance.py runs Cedar's generated conformance corpus through
the decider and writes the figures to examples/cedar/drt-results.json. The
file used to carry the date and the elapsed seconds of its run, so no second
run could reproduce it and the committed file could not be compared with one.
It had also kept a key under a name the tool had stopped writing, and nothing
noticed.

The run's clock is now printed and not written. Held here: what the tool
writes carries no clock and is the same bytes twice; the committed file
carries none; and, with the corpus fetched, the committed file's keys are the
keys the tool writes today.

Breaking this: write `out` whole in main(); or rename a key in run_corpus
without running the capture again.
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

pytest.importorskip("cedarpy")

from tools import cedar_conformance as T  # noqa: E402

COMMITTED = ROOT / "examples" / "cedar" / "drt-results.json"
# Present only when an engine raised on a request (tools/cedar_conformance.py says so where it writes them).
ONLY_WHEN_RAISED = {"raised", "raised_kinds"}


def _a_run(clock: int) -> dict:
    return {"corpus": "c", "pin": "p", "engine": "cedarpy-0.0.0", "tests": 1, "requests": 2, "agree_decision_reason_and_error_presence": 2,
            "disagree": 0, "by_outcome": {"ALLOW": 1, "DENY": 1}, "disagreements_sample": [], "disagreements_without_engine_error": [],
            "corpus_files_digested": 3, "seconds": clock, "generated_utc": f"2026-01-01T00:00:{clock:02d}Z"}


def test_two_runs_that_differ_only_in_their_clock_write_the_same_bytes(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("CEDAR_DRT_ROOT", str(tmp_path))
    monkeypatch.setattr(T, "corpus_tests", lambda root: ["t"])
    written = []
    for clock in (7, 31):
        monkeypatch.setattr(T, "run_corpus", lambda root, tests, engine="cedarpy", clock=clock: _a_run(clock))
        out = tmp_path / f"results-{clock}.json"
        assert T.main(["--out", str(out)]) == 0
        written.append(out.read_bytes())
        # The clock is still told to whoever ran it.
        assert f'"seconds": {clock}' in capsys.readouterr().out
    assert written[0] == written[1]
    kept = json.loads(written[0])
    assert not set(T.CLOCK) & set(kept)
    assert kept == {k: v for k, v in _a_run(7).items() if k not in T.CLOCK}, "nothing but the clock is left out"


def test_the_committed_results_carry_no_clock():
    committed = json.loads(COMMITTED.read_text(encoding="utf-8"))
    assert not set(T.CLOCK) & set(committed), sorted(set(T.CLOCK) & set(committed))
    assert set(T.CLOCK) == {"seconds", "generated_utc"}
    # And it is written as the tool writes it: one-space indent, a final newline, keys in the tool's order.
    assert COMMITTED.read_text(encoding="utf-8") == json.dumps(committed, indent=1) + "\n"


def test_the_committed_results_carry_the_keys_the_tool_writes_today(tmp_path):
    root = os.environ.get("CEDAR_DRT_ROOT")
    if not root:
        pytest.skip("needs Cedar's generated corpus: python3 tools/fetch_cedar_drt.py, then set CEDAR_DRT_ROOT to the directory it prints")
    out = tmp_path / "results.json"
    assert T.main(["--out", str(out), "--limit", "2"]) == 0
    today = json.loads(out.read_text(encoding="utf-8"))
    committed = json.loads(COMMITTED.read_text(encoding="utf-8"))
    assert list(k for k in committed if k not in ONLY_WHEN_RAISED) == list(k for k in today if k not in ONLY_WHEN_RAISED)
    assert (committed["corpus"], committed["pin"], committed["engine"]) == (today["corpus"], today["pin"], today["engine"])
