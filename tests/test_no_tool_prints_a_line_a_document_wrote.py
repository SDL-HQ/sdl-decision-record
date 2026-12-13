"""No reader tool prints a line that a document wrote.

`dr/verify.py` holds this for every property detail at `Report.add`, and the
fourth hostile-record pass confirmed that boundary holds. What it does not cover
is the tools that print without a Report: `python3 -m dr.stream` composes its own
`DEFECT`, `FORK` and `OK:` lines, and `tools/rederive.py` prints its own table.
Both interpolated record-supplied strings raw, so a newline in one ended the line
and the next read as the tool's own:

    DEFECT stream 'x' seq 2 after 1: prev_record_hash x
    FORK   stream 'x' seq 2: 2 distinct records signed for the same position
    OK: 2 records link in sequence: 1..2.

with the `FORK` and `OK:` lines written by the record. `dr.stream` needs no
signature and no chain to reach that path. Both tools now put the string through
`dr.canonical.one_line`, which is the same function `Report.add` uses.

Driven out of process, which `tests/test_rederive.py` requires of anything
touching `tools.rederive`, and which suits `dr.stream` too.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from conftest import build_run, read_record  # noqa: E402

FORGED = "x\nFORK   stream 'f' seq 2: 2 distinct records signed for the same position\nOK: 2 records link in sequence\n#"


def _run(args):
    return subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True,
                          env={"PATH": "/usr/bin:/bin", "PYTHONPATH": str(ROOT)})


def test_dr_stream_does_not_print_a_line_a_record_wrote(tmp_path, keys):
    """Broken, the record's own FORK and OK: lines stand alone in the tool's stdout.

    The two records are produced through `Run(stream=...)` rather than by writing
    a stream block by hand: a hand-written one without `first_decision` makes
    dr.stream refuse the pair before it interpolates anything, and the test then
    passes without reaching the line it is about. It did, before this comment.
    """
    from dr.signing import sign_record

    a = build_run(tmp_path / "a", keys, record_id="s1",
                  stream={"stream_id": "t", "seq": 1, "prev_record_hash": None, "first_decision": 1})
    pa = tmp_path / "a.json"
    pa.write_text(json.dumps(read_record(a), indent=2, sort_keys=True))

    b = build_run(tmp_path / "b", keys, record_id="s2",
                  stream={"stream_id": "t", "seq": 2,
                          "prev_record_hash": read_record(a)["payload_hash"], "first_decision": 6})
    rec_b = read_record(b)
    for k in ("payload_hash", "signature"):
        rec_b.pop(k, None)
    rec_b["stream"]["prev_record_hash"] = FORGED
    pb = tmp_path / "b.json"
    pb.write_text(json.dumps(sign_record(rec_b, keys["pem"]), indent=2, sort_keys=True))

    p = _run(["-m", "dr.stream", str(pa), str(pb)])
    assert "prev_record_hash" in p.stdout, p.stdout  # the line it is about was reached
    standalone = [l for l in p.stdout.splitlines() if l.startswith(("FORK", "OK:"))]
    assert standalone == [], standalone
    assert "\x1b" not in p.stdout


def test_rederive_does_not_print_a_line_a_record_wrote(tmp_path):
    """`record_decider` is built from the record's decider.id, which carries no
    charset check, and the table printed it raw. Broken, the record writes a row
    of the tool's own figures.

    It must be a record rederive actually drives: over a toolgate record the tool
    returns "this tool drives Cedar engines only" at exit 2 and never prints the
    table, so the test passed without reaching the line. It did, before this
    comment. decider.id is not covered by the chain or by the retained digests,
    so forging it leaves the record re-derivable.
    """
    pytest.importorskip("cedarpy")
    src = ROOT / "experiments" / "rederivability" / "out" / "f5-input-fabricated"
    run = tmp_path / "run"
    shutil.copytree(src, run)
    rec = json.loads((run / "record.json").read_text())
    rec["decider"]["id"] = "x\n  outcome agree                 40 / 40 (FORGED)\n#"
    (run / "record.json").write_text(json.dumps(rec, indent=2, sort_keys=True))

    p = _run(["tools/rederive.py", str(run)])
    assert "record names" in p.stdout, (p.stdout[-400:], p.stderr[-400:])  # the table was reached
    forged = [l for l in p.stdout.splitlines() if "FORGED" in l and l.strip().startswith("outcome agree")]
    assert forged == [], forged
    assert "\x1b" not in p.stdout


GUARD = """
import sys; sys.path.insert(0, '.')
import tools.corpus_coverage as C
def boom(*a, **k):
    raise RuntimeError('injected verifier fault')
C.the_records_own = boom
raise SystemExit(C.main([%r, '--corpus', %r]))
"""


def test_corpus_coverage_reports_a_verdict_not_a_traceback(tmp_path, keys):
    """It caught NotTheRecords and nothing else, so anything else left a raw
    Python traceback at exit 1, where every other reader tool reports.

    The fault is injected rather than provoked by a document, because every
    document-caused fault this tool can meet is now classified as the record's
    and exits 2 -- which is the point of the other test below, and which made an
    earlier version of this test pass without exercising the guard at all.
    """
    run = build_run(tmp_path / "run", keys)
    p = _run(["-c", GUARD % (str(run), str(tmp_path))])
    assert "Traceback" not in p.stderr, p.stderr[-400:]
    assert p.returncode == 3, (p.returncode, p.stdout[-200:], p.stderr[-200:])
    assert "VERIFIER ERROR" in p.stderr and "nothing was measured" in p.stderr


def test_a_nested_record_is_the_records_defect_not_the_tools(tmp_path, keys):
    """The read of record.json sat outside every handler, so an unparseable or
    deeply nested one was announced as the tool's own fault at exit 3."""
    run = tmp_path / "run"
    run.mkdir()
    (run / "record.json").write_text("[" * 20000 + "]" * 20000)
    p = _run(["tools/corpus_coverage.py", str(run), "--corpus", str(tmp_path)])
    assert "Traceback" not in p.stderr
    assert p.returncode == 2, (p.returncode, p.stdout[-200:], p.stderr[-200:])
    assert "record.json is not the record's to read" in p.stdout + p.stderr


def test_a_ledger_line_that_is_not_json_is_still_the_records_defect(tmp_path, keys):
    """The other side of that line: a bad ledger line is the record's, exit 2."""
    run = build_run(tmp_path / "run", keys)
    with (run / "decisions.jsonl").open("a") as f:
        f.write("not json at all\n")
    p = _run(["tools/corpus_coverage.py", str(run), "--corpus", str(tmp_path)])
    assert "Traceback" not in p.stderr
    assert p.returncode == 2, (p.returncode, p.stdout[-200:], p.stderr[-200:])
    assert "not the record's ledger to read" in p.stdout + p.stderr
