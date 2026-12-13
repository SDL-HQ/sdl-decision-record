"""`RESULTS.md` is what `render.py` writes over the committed runs; the harness runs.

The committed run files are evidence of one machine on one day; the page is
derived from them and nothing else, so a page that differs from a fresh render
has drifted. With `OPA_BIN` set, one short scenario runs end to end and its
shape is held: a graceful stop with the sink answering loses nothing.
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
RUNS = sorted((HERE / "runs").glob("*.json"))


def test_the_page_is_what_render_writes_over_the_committed_runs(tmp_path):
    out = tmp_path / "RESULTS.md"
    r = subprocess.run([sys.executable, str(HERE / "render.py"), *map(str, RUNS), "--out", str(out)],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr[-2000:]
    assert out.read_text(encoding="utf-8") == (HERE / "RESULTS.md").read_text(encoding="utf-8")


def test_every_committed_run_names_its_configuration_beside_its_figures():
    for p in RUNS:
        run = json.loads(p.read_text(encoding="utf-8"))
        assert run["opa"].startswith("Version:")
        for r in run["results"]:
            for k in ("scenario", "reporting", "stop", "shutdown_grace_period_s", "sink_down_at_stop", "log_level",
                      "rate_target_per_s", "load_seconds", "decided", "received", "lost", "uploads"):
                assert k in r, (p.name, r.get("scenario"), k)
            assert r["lost"] == r["decided"] - r["received_of_decided"]


OPA = os.environ.get("OPA_BIN")


@pytest.mark.skipif(not OPA, reason="set OPA_BIN to an opa binary to run one scenario end to end")
def test_a_graceful_stop_with_the_sink_answering_loses_nothing(tmp_path):
    spec = importlib.util.spec_from_file_location("opa_measure", HERE / "measure.py")
    M = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(M)
    r = M.scenario("short-upload-sigterm", Path(OPA), 50.0, 4.0,
                   reporting={"min_delay_seconds": 2, "max_delay_seconds": 4}, stop_how="SIGTERM")
    assert r["decided"] > 0 and r["lost"] == 0 and r["received_of_decided"] == r["decided"]
