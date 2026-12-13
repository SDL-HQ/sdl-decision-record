"""Re-derivation reports on the rows, policy and inputs the record covers, or it does not report.

`tools/rederive.py` re-decides a record's retained inputs with a published
engine, without the producer's decision code, so that a producer whose
decider lies is caught. It read `decisions.jsonl`, `policy.json` and
`inputs.jsonl` by those names and checked none of them against the record.
A record names its own ledger. Shown on 19 November 2026: a directory whose
signed ledger, under another file name, had 30 of its 40 outcomes changed,
with the honest `decisions.jsonl` left beside it, verified ESTABLISHED, and
this tool then reported `outcome agree 40 / 40`. It was vouching for rows the
record does not cover.

The tool is run in a process of its own (see tests/test_rederive.py).

Breaking this: read the ledger by a fixed name, or skip the comparison with the record's terminal hash or retained digests.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

pytest.importorskip("cedarpy")

from dr import derive  # noqa: E402
from dr.rows import GENESIS, row_hash  # noqa: E402
from dr.signing import sign_record  # noqa: E402
from dr.verify import ESTABLISHED, verify_directory  # noqa: E402

EXAMPLE = ROOT / "examples" / "cedar" / "out" / "toolcalls-store"
KEY = ROOT / "examples" / "keys" / "example-signing-key.pem"
REGISTRY = ROOT / "examples" / "keys" / "registry.json"


#: The tool's own codes, as `tools/rederive.py` names them.
AGREES, DIFFERS, NOT_DRIVEN = 0, 1, 2


def _rederive(d: Path, exits: int = AGREES) -> dict:
    """The JSON result, with the exit status it must come with.

    This asserted 0 for every call, and three of the four results below are a
    re-derivation that differs or a record the tool does not drive. They passed
    because `--json` returned 0 before it looked at the result: the same record
    left at 1 or 2 as text and at 0 as JSON. Review of 28 November 2026,
    finding 4. The status is now part of what each test states.
    """
    p = subprocess.run([sys.executable, "tools/rederive.py", str(d), "--json"], cwd=ROOT, capture_output=True, text=True)
    assert p.returncode == exits, (p.returncode, p.stderr)
    text = subprocess.run([sys.executable, "tools/rederive.py", str(d)], cwd=ROOT, capture_output=True, text=True)
    assert text.returncode == p.returncode, ("text and --json leave with different codes", text.returncode, p.returncode)
    return json.loads(p.stdout)


def _rows(d: Path, name: str = "decisions.jsonl"):
    return [json.loads(l) for l in (d / name).read_text().splitlines()]


def _sign(d: Path, rows, ledger_name: str) -> None:
    """The record signed again by its producer over `rows`, which are written under `ledger_name`."""
    prev = GENESIS
    for r in rows:
        r["prev_hash"] = prev
        r["row_hash"] = row_hash(prev, r)
        prev = r["row_hash"]
    (d / ledger_name).write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    record = json.loads((d / "record.json").read_text())
    for k in ("payload_hash", "signature"):
        record.pop(k, None)
    derived = derive.derive_all(rows)
    record["ledger"].update(path=ledger_name, terminal_hash=prev, row_count=len(rows))
    record["counts"], record["policy_digests"] = derived["counts"], derived["policy_digests"]
    if "benchmark" in record:
        record["benchmark"] = derived["benchmark"]
    (d / "record.json").write_text(json.dumps(sign_record(record, KEY.read_bytes()), indent=2, sort_keys=True) + "\n")


@pytest.fixture
def run(tmp_path):
    d = tmp_path / "run"
    shutil.copytree(EXAMPLE, d)
    return d


def test_the_committed_record_rederives_as_it_did(run):
    out = _rederive(run)
    assert out["supported"] is True and out["outcome_agree"] == out["rows"] == 40


def test_the_ledger_read_is_the_one_the_record_names(run):
    rows = _rows(run)
    denied = [r for r in rows if r["outcome"] == "DENY"]
    for r in denied:
        r["outcome"] = "ALLOW"
    _sign(run, rows, "ledger.jsonl")  # decisions.jsonl stays beside it, honest, and the record no longer names it
    assert verify_directory(run, REGISTRY).verdict == ESTABLISHED  # no replay was asked for, and the record is consistent
    out = _rederive(run, exits=DIFFERS)
    assert out["supported"] is True
    assert out["outcome_agree"] == len(rows) - len(denied) and out["outcome_differ"] == len(denied) > 0


def test_rows_that_are_not_the_records_are_not_reported_on(run):
    honest = (run / "decisions.jsonl").read_text()
    rows = _rows(run)
    for r in rows:
        if r["outcome"] == "DENY":
            r["outcome"] = "ALLOW"
    _sign(run, rows, "decisions.jsonl")
    (run / "decisions.jsonl").write_text(honest)  # a whole and consistent chain, of another run's rows
    out = _rederive(run, exits=NOT_DRIVEN)
    assert out["supported"] is False and "not the ledger the record covers" in out["why"]


def test_a_policy_or_inputs_file_the_record_does_not_retain_by_digest_is_not_reported_on(run):
    for name in ("policy.json", "inputs.jsonl"):
        d = run.parent / name.replace(".", "-")
        shutil.copytree(EXAMPLE, d)
        with open(d / name, "a") as f:
            f.write("\n")
        out = _rederive(d, exits=NOT_DRIVEN)
        assert out["supported"] is False and f"{name} in this directory is not the file the record retains" in out["why"], name
