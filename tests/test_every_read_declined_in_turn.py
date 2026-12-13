"""Every read the two verifiers make, declined one at a time.

A read this reader declines, because the file is past the reader's own limit,
says nothing about the record. So it may not fail a property, may not pass
one, and may not stop the command: the property that needed the file is
unknown and says why.

That was held for the files `dr.verify` reads from a record's directory, by a
test that lowers the limit under each of them. It was not held for the reads
that test does not reach. Review of 28 November 2026, on 6e2a47b:

- the decider registry over the limit: the handler recorded `invocation`
  unknown and did not return, and the next line read a name the branch had not
  bound. `UnboundLocalError`, printed as a fault in the verifier at exit 3;
- a receipt over the limit, and the producer's registry over the limit: no
  handler, exit 3;
- `tools/verify_arrival.py` reads `record.json` a second time, with no
  handler: one record under one limit gave NOT ESTABLISHED at exit 1 from
  `dr.verify` and "a fault in the verifier" at exit 3 from this tool. The
  attester's registry and the attester's log were the same.

Each was one missing clause, and finding them one at a time is how the next
one stays. So this test does not name the reads. It counts how many reads a
full verification makes, then runs it once for each, declining that read, and
holds every run to the same three statements. A read added later is counted
with the rest.

Breaking this: remove the `return` after `invocation` is recorded unknown in
`dr/verify.py`; drop `ReaderDeclined` from what `load_registry` reports as an
unreadable registry; let `add_arrival` read `record.json` with no handler.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import dr.canonical as canonical  # noqa: E402
import tools.arrive as arrive  # noqa: E402
import tools.verify_arrival as verify_arrival  # noqa: E402
from dr import witness  # noqa: E402
from dr.emit import Run  # noqa: E402
from dr.signing import generate_private_key_pem, public_key_pem  # noqa: E402
from dr.verify import verify_directory  # noqa: E402
from emitters import toolgate  # noqa: E402

POLICY = {"tools": {"get_weather": {"args": {"city": "string"}}, "lookup_order": {"args": {"order_id": "integer"}}}}
INPUTS = [
    {"tool": "get_weather", "args": {"city": "Auckland"}},
    {"tool": "lookup_order", "args": {"order_id": 7}},
    {"tool": "delete_everything", "args": {}},
    {"tool": "lookup_order", "args": {"order_id": "7"}},
]
MARK = "declined by the test, read number"


def _registry(path: Path, **keys: bytes) -> Path:
    path.write_text(json.dumps({"registry_version": 1, "keys": [
        {"key_id": k, "status": "active", "public_key_pem": public_key_pem(pem)} for k, pem in keys.items()]}))
    return path


#: Built once and kept. Not a fixture, on purpose: a fixture that runs the code
#: under test raises in setup when that code is broken, pytest reports the test
#: as an ERROR and not a failure, and the mutation run refuses any suite with
#: an ERROR line as one that did not run. On 29 November 2026 a mutation that
#: stops a record being written was "not measured" for that reason, by the two
#: fixtures that were here, and the table run it was part of was thrown away.
#: Called from a test's body, the same exception is that test failing.
_BUILT: dict = {}


def the_world(tmp_path_factory):
    """A stream of two records, and for the second one everything a reader can
    hand either verifier: the prior, receipts, a witness statement, the
    decider's attestations, the attester's log. The second record's rows name
    a row of the first by hash, so the prior's ledger is read too."""
    if "world" not in _BUILT:
        _BUILT["world"] = _a_world(tmp_path_factory.mktemp("declined"))
    return _BUILT["world"]


def _a_world(tmp):
    keys = {k: generate_private_key_pem() for k in ("producer", "decider", "customer", "auditor")}
    att = arrive.Attester(tmp / "attester.log.jsonl", key_id="customer", private_key_pem=keys["customer"])
    arrivals = [att.arrive(x) for x in INPUTS]
    att.close()

    def run(name, decided, stream, prior_row=None):
        d = tmp / name
        decider = toolgate.Decider(POLICY)
        r = Run(d, decider_id=toolgate.DECIDER_ID, decider_version=toolgate.DECIDER_VERSION, outcomes=toolgate.OUTCOMES,
                policy=POLICY, record_id=name, signing_key_id="producer", private_key_pem=keys["producer"],
                decider_key_id="decider", decider_private_key_pem=keys["decider"], stream=stream, issue_receipts=True)
        for i, (x, n) in enumerate(decided, start=1):
            outcome, reason, ext = decider.decide(x)
            ext = {**(ext or {}), arrive.EXT_KEY: n}
            if prior_row and i == 1:
                ext["prior_row"] = prior_row
            r.decide(x, outcome, reason, ts=f"2026-11-28T00:00:{i:02d}Z", ext=ext, enforcing=decider.enforcing())
        (d / arrive.ARRIVALS_FILE).write_text("".join(json.dumps(a, sort_keys=True) + "\n" for a in arrivals))
        r.close(issued_at="2026-11-28T01:00:00Z")
        return d, r.receipts

    first, _ = run("first", [(INPUTS[0], 1), (INPUTS[1], 2)],
                   {"stream_id": "s", "seq": 1, "prev_record_hash": None, "first_decision": 1})
    first_record = json.loads((first / "record.json").read_text())
    first_row = json.loads((first / "decisions.jsonl").read_text().splitlines()[0])
    second, receipts = run("second", [(INPUTS[2], 3), (INPUTS[3], 4)],
                           {"stream_id": "s", "seq": 2, "prev_record_hash": first_record["payload_hash"], "first_decision": 3},
                           prior_row=first_row["row_hash"])
    receipt_paths = []
    for i, receipt in enumerate(receipts, start=1):
        receipt_paths.append(tmp / f"receipt-{i}.json")
        receipt_paths[-1].write_text(json.dumps(receipt, sort_keys=True))
    statement = tmp / "witness.json"
    statement.write_text(json.dumps(witness.countersign(
        json.loads((second / "record.json").read_text())["payload_hash"],
        witness_key_id="auditor", private_key_pem=keys["auditor"], witnessed_at="2026-11-28T02:00:00Z")))
    (tmp / "producer-key.pem").write_bytes(keys["producer"])
    return {
        "first": first, "second": second, "receipts": receipt_paths, "statement": statement,
        "producer_key": tmp / "producer-key.pem",
        "log": tmp / "attester.log.jsonl",
        "producer": _registry(tmp / "producer.json", producer=keys["producer"]),
        "decider": _registry(tmp / "decider.json", decider=keys["decider"]),
        "customer": _registry(tmp / "customer.json", customer=keys["customer"]),
        "auditor": _registry(tmp / "auditor.json", auditor=keys["auditor"]),
    }


def _the_reference_verifier(w):
    return verify_directory(
        w["second"], w["producer"], replay_module="emitters.toolgate",
        prior_record=w["first"] / "record.json", receipt_paths=w["receipts"],
        witness_statement=w["statement"], witness_registry=w["auditor"], decider_registry=w["decider"])


def _the_arrival_verifier(w):
    report = verify_directory(w["second"], w["producer"], replay_module="emitters.toolgate",
                              prior_record=w["first"] / "record.json", decider_registry=w["decider"])
    verify_arrival.add_arrival(report, w["second"], registry=w["producer"], attester_registry=w["customer"],
                               decider_registry=w["decider"], arrival_log=w["log"], prior=w["first"])
    return report


RUNS = {"dr.verify": _the_reference_verifier, "tools/verify_arrival.py": _the_arrival_verifier}


def _declining(monkeypatch, which):
    """Decline read number `which` (from 1), or none when it is 0. Both read
    functions end in `_to_bound`, looked up in the module when they are called,
    so one replacement reaches every read however its caller imported it."""
    real, count = canonical._to_bound, {"reads": 0}

    def to_bound(fd, limit, where):
        count["reads"] += 1
        if count["reads"] == which:
            canonical.os.close(fd)
            raise canonical.LedgerTooLarge(f"{canonical.one_line(str(where))}: {MARK} {which}")
        return real(fd, limit, where)

    monkeypatch.setattr(canonical, "_to_bound", to_bound)
    return count


def _states(report):
    return {p["property"]: p["state"] for p in report.properties}


def the_baseline(world):
    """How many reads each run makes with nothing declined, and what it reports."""
    if "baseline" not in _BUILT:
        out = {}
        for name, run in RUNS.items():
            with pytest.MonkeyPatch.context() as mp:
                count = _declining(mp, 0)
                report = run(world)
            out[name] = (count["reads"], report)
        _BUILT["baseline"] = out
    return _BUILT["baseline"]


@pytest.mark.parametrize("name", sorted(RUNS))
def test_the_run_is_established_and_reads_what_it_was_given(tmp_path_factory, name):
    """The premise. A run that is not established to begin with, or that reads
    three files, would let everything below pass on very little."""
    reads, report = the_baseline(the_world(tmp_path_factory))[name]
    assert report.verdict == 0, _states(report)
    assert reads >= {"dr.verify": 14, "tools/verify_arrival.py": 16}[name], reads


@pytest.mark.parametrize("name", sorted(RUNS))
def test_a_declined_read_is_a_property_unknown_and_never_a_fault(tmp_path_factory, monkeypatch, name):
    world = the_world(tmp_path_factory)
    reads, clean = the_baseline(world)[name]
    passed_or_failed, unmarked = [], []
    for which in range(1, reads + 1):
        with monkeypatch.context() as mp:
            count = _declining(mp, which)
            try:
                report = RUNS[name](world)
            except Exception as exc:  # noqa: BLE001 -- the statement under test is that nothing is raised
                pytest.fail(f"{name}: with read {which} of {reads} declined, {type(exc).__name__}: {exc}")
        assert count["reads"] >= which
        failed = sorted(k for k, v in _states(report).items() if v == "failed")
        if report.verdict != 1 or failed:
            passed_or_failed.append((which, report.verdict, failed))
        if not any(MARK in p["detail"] for p in report.properties if p["state"] == "unknown"):
            unmarked.append(which)
    assert not passed_or_failed, (
        f"{name}: (read declined, verdict, properties failed) -- a record that verifies must read "
        f"NOT ESTABLISHED with nothing failed when any one read is declined: {passed_or_failed}")
    assert not unmarked, f"{name}: no unknown property says which read was declined, for reads {unmarked}"
