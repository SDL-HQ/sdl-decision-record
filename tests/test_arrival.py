"""The arrival property, over toolgate so no engine is needed.

Run with the suite.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import tools.arrive as arrive  # noqa: E402
import tools.verify_arrival as verify_arrival  # noqa: E402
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
    {"tool": "get_weather", "args": {"city": "Auckland"}},  # the same bytes twice: two arrivals, two rows
]


def registry(path: Path, **keys: bytes) -> Path:
    path.write_text(json.dumps({"registry_version": 1, "keys": [
        {"key_id": k, "status": "active", "public_key_pem": public_key_pem(pem)} for k, pem in keys.items()]}))
    return path


@pytest.fixture
def world(tmp_path):
    keys = {k: generate_private_key_pem() for k in ("producer", "decider", "customer")}
    return {
        "keys": keys,
        "producer": registry(tmp_path / "producer.json", producer=keys["producer"]),
        "decider": registry(tmp_path / "decider.json", decider=keys["decider"]),
        "customer": registry(tmp_path / "customer.json", customer=keys["customer"]),
        "theatre": registry(tmp_path / "theatre.json", producer=keys["producer"]),
        "tmp": tmp_path,
    }


def build(world, name, *, seen=None, decided=None, attester="customer", link=lambda i: i, retain_arrivals=True, keyed=False, retain_inputs=True,
          decline_at=None, decline_without_decider=False, retain_subset=None):
    seen = INPUTS if seen is None else seen
    decided = INPUTS if decided is None else decided
    d = world["tmp"] / name
    att = arrive.Attester(world["tmp"] / f"{name}.log.jsonl", key_id=attester, private_key_pem=world["keys"][attester])
    arrivals = [att.arrive(x) for x in seen]
    att.close()
    decider = toolgate.Decider(POLICY)
    outcomes = list(toolgate.OUTCOMES) + (["DECLINED"] if decline_at else [])
    run = Run(d, decider_id=toolgate.DECIDER_ID, decider_version=toolgate.DECIDER_VERSION, outcomes=outcomes, policy=POLICY,
              record_id=f"t-{name}", signing_key_id="producer", private_key_pem=world["keys"]["producer"],
              decider_key_id="decider", decider_private_key_pem=world["keys"]["decider"],
              keyed_digests=keyed, salt=b"\x02" * 32 if keyed else None, retain_inputs=retain_inputs)
    for i, x in enumerate(decided, start=1):
        outcome, reason, ext = decider.decide(x)
        ext = dict(ext or {})
        if link(i) is not None:
            ext[arrive.EXT_KEY] = link(i)
        if decline_at == i:
            run.decide(x, "DECLINED", "budget-exhausted", ts=f"2026-10-26T00:00:{i:02d}Z", ext=ext,
                       decided_by_decider=not decline_without_decider, enforcing=decider.enforcing())
            continue
        run.decide(x, outcome, reason, ts=f"2026-10-26T00:00:{i:02d}Z", ext=ext, enforcing=decider.enforcing())
    if retain_arrivals:
        kept = arrivals if retain_subset is None else [a for a in arrivals if retain_subset(a["arrival_seq"])]
        (d / arrive.ARRIVALS_FILE).write_text("".join(json.dumps(a, sort_keys=True) + "\n" for a in kept))
    run.close(issued_at="2026-10-26T01:00:00Z")
    return d, world["tmp"] / f"{name}.log.jsonl"


def arrival_state(world, d, *, attester_registry="customer", arrival_log=None, prior=None, prop="arrival"):
    report = verify_directory(d, world["producer"], decider_registry=world["decider"])
    verify_arrival.add_arrival(report, d, registry=world["producer"], attester_registry=world[attester_registry] if attester_registry else None,
                               decider_registry=world["decider"], arrival_log=arrival_log, prior=prior)
    return report.state(prop), report.verdict, next(p["detail"] for p in report.properties if p["property"] == prop)


def test_honest_run_establishes_and_the_reference_verifier_is_untouched(world):
    d, _ = build(world, "honest")
    assert verify_directory(d, world["producer"], decider_registry=world["decider"]).verdict == 0
    state, verdict, _ = arrival_state(world, d)
    assert (state, verdict) == ("established", 0)


def test_a_fabricated_input_fails_however_the_producer_copes(world):
    fab = [dict(x) for x in INPUTS]
    fab[2] = {"tool": "get_weather", "args": {"city": "Wellington"}}  # a benign call that never arrived
    d, _ = build(world, "kept-link", decided=fab)
    assert arrival_state(world, d)[0] == "failed"
    d, _ = build(world, "dropped-link", decided=fab, link=lambda i: None if i == 3 else i)
    assert arrival_state(world, d)[0] == "failed"


def test_the_producer_attesting_its_own_inputs_is_unknown_not_established(world):
    d, _ = build(world, "theatre", attester="producer")
    state, verdict, detail = arrival_state(world, d, attester_registry="theatre")
    assert (state, verdict) == ("unknown", 1)
    assert "producer key" in detail


def test_withholding_the_log_is_not_claimed_and_the_attesters_copy_restores_it(world):
    fab = [dict(x) for x in INPUTS]
    fab[2] = {"tool": "get_weather", "args": {"city": "Wellington"}}
    d, log = build(world, "withheld", decided=fab, retain_arrivals=False)
    assert arrival_state(world, d)[0] == "n/a"
    assert arrival_state(world, d, arrival_log=log)[0] == "failed"


def test_two_rows_naming_one_arrival_fail(world):
    d, _ = build(world, "dup", decided=INPUTS + [INPUTS[2]], link=lambda i: 3 if i == 6 else i)
    state, _, detail = arrival_state(world, d)
    assert state == "failed" and "decided twice" in detail


def test_the_same_bytes_arriving_twice_are_two_arrivals_and_establish(world):
    # INPUTS[0] == INPUTS[4]; a digest alone could not tell them apart.
    d, _ = build(world, "twice")
    assert arrival_state(world, d)[0] == "established"


def test_keyed_rows_need_the_retained_inputs(world):
    d, _ = build(world, "keyed", keyed=True)
    assert arrival_state(world, d)[0] == "established"
    d, _ = build(world, "keyed-withheld", keyed=True, retain_inputs=False)
    assert arrival_state(world, d)[0] == "unknown"


def test_the_two_copies_of_the_log_must_be_the_same_bytes(world):
    d, log = build(world, "two-copies")
    other = world["tmp"] / "other.jsonl"
    other.write_text(log.read_text() + "\n")  # one byte of difference
    assert arrival_state(world, d, arrival_log=other)[0] == "failed"
    assert arrival_state(world, d, arrival_log=log)[0] == "established"


def test_the_row_names_the_arrival_inside_the_hash(world):
    d, _ = build(world, "bound")
    rows = [json.loads(l) for l in (d / "decisions.jsonl").read_text().splitlines() if l.strip()]
    assert all(r["ext"][arrive.EXT_KEY] == r["seq"] for r in rows)
    # Re-pointing a row's link without re-hashing is caught by chain, before arrival is reached.
    rows[1]["ext"][arrive.EXT_KEY] = 1
    (d / "decisions.jsonl").write_text("".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for r in rows))
    report = verify_directory(d, world["producer"], decider_registry=world["decider"])
    assert report.state("chain") == "failed"


# --- arrivals_accounted ---------------------------------------------------------

def test_from_the_record_alone_accounting_is_not_claimed(world):
    d, _ = build(world, "acc-record")
    state, verdict, _ = arrival_state(world, d, prop="arrivals_accounted")
    assert (state, verdict) == ("n/a", 0)


def test_from_the_attesters_log_the_middle_is_established(world):
    d, log = build(world, "acc-attester")
    state, verdict, _ = arrival_state(world, d, arrival_log=log, prop="arrivals_accounted")
    assert (state, verdict) == ("established", 0)


def test_an_omitted_decision_inside_the_range_is_refuted(world):
    # The producer received five arrivals and recorded four: arrival 3 has no row.
    decided = [INPUTS[0], INPUTS[1], INPUTS[3], INPUTS[4]]
    links = {1: 1, 2: 2, 3: 4, 4: 5}
    d, log = build(world, "acc-omitted", decided=decided, link=lambda i: links[i])
    assert arrival_state(world, d, arrival_log=log)[0] == "established"  # every row's input did arrive
    state, verdict, detail = arrival_state(world, d, arrival_log=log, prop="arrivals_accounted")
    assert (state, verdict) == ("failed", 2) and "arrival [3]" in detail
    # The producer's own retained copy shows the same gap: refuted from either copy.
    assert arrival_state(world, d, prop="arrivals_accounted")[0] == "failed"


def test_a_log_with_an_arrival_cut_out_does_not_account_for_the_range(world):
    # The producer drops decision 3 and hands over a copy of the attester's log
    # with arrival 3 removed. Without the hole check this would be established.
    decided = [INPUTS[0], INPUTS[1], INPUTS[3], INPUTS[4]]
    links = {1: 1, 2: 2, 3: 4, 4: 5}
    d, log = build(world, "acc-trimmed-log", decided=decided, link=lambda i: links[i], retain_arrivals=False)
    trimmed = world["tmp"] / "trimmed.log.jsonl"
    trimmed.write_text("".join(l + "\n" for l in log.read_text().splitlines() if json.loads(l)["arrival_seq"] != 3))
    assert arrival_state(world, d, arrival_log=trimmed)[0] == "established"  # every row's own arrival is there
    state, verdict, detail = arrival_state(world, d, arrival_log=trimmed, prop="arrivals_accounted")
    assert (state, verdict) == ("failed", 2) and "no arrival numbered [3]" in detail


def test_a_retained_copy_with_a_hole_refutes_itself(world):
    # The same omission with the trimmed copy retained under the record: from the record
    # alone this was "not claimed"; the hole in the copy's own numbering now refutes it.
    decided = [INPUTS[0], INPUTS[1], INPUTS[3], INPUTS[4]]
    links = {1: 1, 2: 2, 3: 4, 4: 5}
    d, _ = build(world, "acc-trimmed-retained", decided=decided, link=lambda i: links[i], retain_subset=lambda n: n != 3)
    state, verdict, detail = arrival_state(world, d, prop="arrivals_accounted")
    assert (state, verdict) == ("failed", 2) and "no arrival numbered [3]" in detail


def test_a_refusal_to_decide_is_a_decision_about_that_arrival(world):
    # SPEC section 16.4: the input arrived and the procedure declined it. A row naming the
    # arrival with a declared declining outcome leaves no gap in the range.
    d, log = build(world, "acc-declined", decline_at=3)
    state, verdict, _ = arrival_state(world, d, arrival_log=log, prop="arrivals_accounted")
    assert (state, verdict) == ("established", 0)


def test_a_producer_side_refusal_without_the_decider_is_the_invocation_limit(world):
    # The same row written by the producer alone (section 15's decided_by_decider=False):
    # the range is accounted for and `invocation` fails on that row. The limit, not a gap.
    d, log = build(world, "acc-declined-producer", decline_at=3, decline_without_decider=True)
    report = verify_directory(d, world["producer"], decider_registry=world["decider"])
    assert report.state("invocation") == "failed"
    state, verdict, _ = arrival_state(world, d, arrival_log=log, prop="arrivals_accounted")
    assert (state, verdict) == ("established", 2)


def test_arrivals_outside_the_named_range_are_not_judged(world):
    # Arrivals 1 and 5 belong to neighbouring records; this record decided 2-4.
    d, log = build(world, "acc-neighbours", decided=INPUTS[1:4], link=lambda i: i + 1)
    state, _, detail = arrival_state(world, d, arrival_log=log, prop="arrivals_accounted")
    assert state == "established" and "between 2 and 4" in detail


def _stream_pair(world, name, first, second, *, link_them=True, seen=None):
    """Two records over one attester log: `first` and `second` are lists of
    (input, arrival number). The second names the first as its predecessor
    unless `link_them` is False, when it names a record that does not exist."""
    att = arrive.Attester(world["tmp"] / f"{name}.log.jsonl", key_id="customer", private_key_pem=world["keys"]["customer"])
    arrivals = [att.arrive(x) for x in (INPUTS if seen is None else seen)]
    att.close()

    def run(tag, decided, stream):
        d = world["tmp"] / f"{name}-{tag}"
        decider = toolgate.Decider(POLICY)
        r = Run(d, decider_id=toolgate.DECIDER_ID, decider_version=toolgate.DECIDER_VERSION, outcomes=toolgate.OUTCOMES, policy=POLICY,
                record_id=f"t-{name}-{tag}", signing_key_id="producer", private_key_pem=world["keys"]["producer"], stream=stream)
        for i, (x, n) in enumerate(decided, start=1):
            o, why, ext = decider.decide(x)
            r.decide(x, o, why, ts=f"2026-10-27T00:00:{i:02d}Z", ext={**(ext or {}), arrive.EXT_KEY: n}, enforcing=decider.enforcing())
        (d / arrive.ARRIVALS_FILE).write_text("".join(json.dumps(a, sort_keys=True) + "\n" for a in arrivals))
        r.close(issued_at="2026-10-27T01:00:00Z")
        return d

    prior = run("prior", first, {"stream_id": name, "seq": 1, "prev_record_hash": None, "first_decision": 1})
    named = json.loads((prior / "record.json").read_text())["payload_hash"] if link_them else "sha256:" + "0" * 64
    this = run("this", second, {"stream_id": name, "seq": 2, "prev_record_hash": named, "first_decision": len(first) + 1})
    return prior, this, world["tmp"] / f"{name}.log.jsonl"


def test_a_prior_record_closes_the_seam(world):
    # Prior record decided arrivals 1-2; this one decided 4-5; arrival 3 fell between.
    prior, this, log = _stream_pair(world, "seam", [(INPUTS[0], 1), (INPUTS[1], 2)], [(INPUTS[3], 4), (INPUTS[4], 5)])
    assert arrival_state(world, this, arrival_log=log, prop="arrivals_accounted")[0] == "established"  # alone: 4-5, fine
    state, _, detail = arrival_state(world, this, arrival_log=log, prior=prior, prop="arrivals_accounted")
    assert state == "failed" and "arrival [3]" in detail


def test_a_seam_with_nothing_in_it_is_established_from_the_prior_records_last_arrival(world):
    prior, this, log = _stream_pair(world, "whole", [(INPUTS[0], 1), (INPUTS[1], 2)], [(INPUTS[2], 3), (INPUTS[3], 4), (INPUTS[4], 5)])
    report = verify_directory(this, world["producer"], decider_registry=world["decider"])
    verify_arrival.add_arrival(report, this, registry=world["producer"], attester_registry=world["customer"],
                               decider_registry=world["decider"], arrival_log=log, prior=prior)
    accounted = next(p for p in report.properties if p["property"] == "arrivals_accounted")
    assert accounted["state"] == "established", accounted["detail"]
    assert accounted["range"] == {"first": 3, "last": 5, "accounted": 3}


def test_a_prior_that_is_not_the_records_predecessor_does_not_move_the_range(world):
    """The range began after whatever record `--prior-run` named. This record
    decided arrivals 2, 4 and 5 and left 3 out, which fails alone. Given any
    record whose rows name arrival 3, the range became 4 to 5 and the property
    read `established`. Review of 28 November 2026, finding 2.

    A failure of the range the rows themselves name is true whatever the prior
    is, so it stays a failure. A range that is accounted for, with a prior that
    is not the predecessor, is unknown: the seam was asked about and not judged.
    """
    omits, log = build(world, "omits-3", decided=[INPUTS[1], INPUTS[3], INPUTS[4]], link=lambda i: {1: 2, 2: 4, 3: 5}[i])
    other, _ = build(world, "another-record", decided=INPUTS[:3])
    assert arrival_state(world, omits, arrival_log=log, prop="arrivals_accounted")[0] == "failed"
    state, _, detail = arrival_state(world, omits, arrival_log=log, prior=other, prop="arrivals_accounted")
    assert state == "failed" and "arrival [3]" in detail, (state, detail)

    whole, log = build(world, "whole-4-5", decided=INPUTS[3:], link=lambda i: i + 3)
    assert arrival_state(world, whole, arrival_log=log, prop="arrivals_accounted")[0] == "established"
    state, verdict, detail = arrival_state(world, whole, arrival_log=log, prior=other, prop="arrivals_accounted")
    assert (state, verdict) == ("unknown", 1), (state, detail)
    assert "no stream block" in detail, detail


def test_a_stream_record_given_a_prior_it_does_not_name_is_unknown(world):
    prior, this, log = _stream_pair(world, "unlinked", [(INPUTS[0], 1), (INPUTS[1], 2), (INPUTS[2], 3)],
                                    [(INPUTS[3], 4), (INPUTS[4], 5)], link_them=False)
    state, _, detail = arrival_state(world, this, arrival_log=log, prior=prior, prop="arrivals_accounted")
    assert state == "unknown" and "prev_record_hash" in detail, (state, detail)


@pytest.mark.parametrize("rechained", [False, True], ids=["a row edited in place", "a whole chain of other rows"])
def test_a_prior_whose_ledger_is_not_the_one_it_signs_is_unknown(world, rechained):
    """The link holds the prior's record. The rows the range is taken from are
    in the prior's ledger, which is another file, and has to be the one the
    prior's record signs. Edited in place, the chain does not re-derive at all.
    Chained again from the start it is a whole and consistent ledger, of rows
    the prior's record does not sign, and only the terminal hash says so."""
    from dr.rows import GENESIS, row_hash

    prior, this, log = _stream_pair(world, f"swapped-{rechained}", [(INPUTS[0], 1), (INPUTS[1], 2)],
                                    [(INPUTS[2], 3), (INPUTS[3], 4), (INPUTS[4], 5)])
    ledger = prior / "decisions.jsonl"
    rows = [json.loads(l) for l in ledger.read_text().splitlines()]
    rows[-1]["ext"][arrive.EXT_KEY] = 1     # the prior now ends at arrival 1, so 2 would be a hole
    if rechained:
        prev = GENESIS
        for r in rows:
            r["prev_hash"] = prev
            r["row_hash"] = prev = row_hash(prev, r)
    ledger.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    state, _, detail = arrival_state(world, this, arrival_log=log, prior=prior, prop="arrivals_accounted")
    assert state == "unknown" and "ledger" in detail, (state, detail)
    assert ("terminal hash" in detail) is rechained, detail


@pytest.mark.parametrize("prior_last", [3, 4, 5, 9])
def test_a_prior_that_ends_at_or_after_this_records_first_arrival_is_not_a_range(prior_last):
    """`accounted` took the prior's last arrival plus one as the lower bound
    whatever it was. With the bound above the first arrival this record names,
    the range left out the record's own rows; above the last, it was empty, and
    an empty range has no arrival without a row, so it was established."""
    arrivals = [{"arrival_seq": n} for n in range(1, 10)]
    rows = [{"seq": i, "ext": {arrive.EXT_KEY: n}} for i, n in enumerate((3, 4, 5), start=1)]
    prior_rows = [{"seq": 1, "ext": {arrive.EXT_KEY: prior_last}}]
    state, detail, _ = arrive.accounted(arrivals, rows, from_attester=True, prior_rows=prior_rows)
    assert state == "unknown", (state, detail)
    assert f"arrival {prior_last}" in detail


def test_a_prior_whose_rows_name_no_arrival_gives_no_place_to_begin():
    arrivals = [{"arrival_seq": n} for n in range(1, 6)]
    rows = [{"seq": i, "ext": {arrive.EXT_KEY: n}} for i, n in enumerate((3, 4, 5), start=1)]
    state, detail, _ = arrive.accounted(arrivals, rows, from_attester=True, prior_rows=[{"seq": 1, "ext": {}}])
    assert state == "unknown", (state, detail)


def test_a_hole_in_this_records_own_range_fails_whatever_the_prior_is():
    arrivals = [{"arrival_seq": n} for n in range(1, 6)]
    rows = [{"seq": 1, "ext": {arrive.EXT_KEY: 2}}, {"seq": 2, "ext": {arrive.EXT_KEY: 5}}]
    for prior_last in (1, 3, 9):
        state, detail, _ = arrive.accounted(arrivals, rows, from_attester=True,
                                            prior_rows=[{"seq": 1, "ext": {arrive.EXT_KEY: prior_last}}])
        assert state == "failed" and "arrival [3, 4]" in detail, (prior_last, state, detail)


def test_the_retained_arrival_log_is_read_beneath_the_records_directory(world, monkeypatch):
    """The record's own copy was read as a path this reader was given, which
    follows a link. `retained` had checked the file beneath the directory first,
    so the two reads were of one name by two rules."""
    d, _ = build(world, "rooted")
    asked = []
    real = arrive.load
    monkeypatch.setattr(arrive, "load", lambda path, root=None: asked.append((Path(path), root)) or real(path, root=root))
    assert arrival_state(world, d)[0] == "established"
    assert asked == [(d / arrive.ARRIVALS_FILE, d)], asked


@pytest.mark.parametrize("damage, expected", [
    (lambda a: {k: v for k, v in a.items() if k != "input_digest"}, "failed"),
    (lambda a: {k: v for k, v in a.items() if k != "payload_hash"}, "failed"),
    (lambda a: {k: v for k, v in a.items() if k != "signature"}, "failed"),
    (lambda a: {**a, "attester_key_id": ["customer"]}, "failed"),
    (lambda a: {**a, "input_digest": []}, "failed"),
    (lambda a: {**a, "signature": 7}, "unknown"),
    (lambda a: 7, "failed"),
])
def test_an_arrival_of_any_shape_is_a_state_and_never_a_fault(world, damage, expected):
    """An arrival is a line of a file someone else wrote. One with no
    `input_digest` was a KeyError in `arrive.check`, so the command said
    "a fault in the verifier" at exit 3 about a log the attester or the
    producer had damaged."""
    d, log = build(world, "shapes", retain_arrivals=False)
    arrivals = [json.loads(l) for l in log.read_text().splitlines()]
    log.write_text("".join(json.dumps(damage(a), sort_keys=True) + "\n" for a in arrivals))
    assert arrival_state(world, d, arrival_log=log)[0] == expected


@pytest.mark.parametrize("text", ["{not json\n", '{"seq": [1], "input": 1}\n', '{"seq": 1}\n', "[" * 100_000 + "\n"])
def test_retained_inputs_that_cannot_be_read_leave_arrival_short_of_established(world, text):
    """With keyed digests the plain digest is recomputed from the retained
    input. With the attester's log supplied and none retained, nothing before
    that read has looked at `inputs.jsonl`, and a line there that was not JSON
    was raised to the command's guard."""
    d, log = build(world, "keyed-inputs", retain_arrivals=False, keyed=True)
    (d / "inputs.jsonl").write_text(text)
    state, verdict, _ = arrival_state(world, d, arrival_log=log)
    assert state in ("unknown", "failed") and verdict == 2, (state, verdict)   # `retained` has failed


# --- a keyed row's input is the row's, or it is not evidence -------------------
#
# A keyed row carries HMAC(salt, input), so the plain digest the attester signed
# has to be recomputed from the input itself. The check took that input from
# `inputs.jsonl` by name and never asked whether it was the row's. With the
# attester's log given on the command line and none retained, nothing before it
# had asked either. Review of 29 November 2026, on 1a06141.

SALT = b"\x02" * 32            # the salt `build` gives a keyed run
SWAPPED = [{"tool": "delete_everything", "args": {}}] * 3     # what the gate was given instead of what arrived


def _inputs_file(d: Path, salt: bytes, inputs) -> None:
    (d / "inputs.jsonl").write_text(json.dumps({"salt": salt.hex()}) + "\n"
                                    + "".join(json.dumps({"seq": i, "input": x}) + "\n" for i, x in enumerate(inputs, start=1)))


@pytest.mark.parametrize("salt", [b"\x00" * 32, SALT], ids=["any salt", "the run's own salt"])
def test_an_input_beside_a_keyed_record_that_its_row_does_not_cover_is_not_arrival_evidence(world, salt):
    """The gate decided three inputs that did not arrive. The record is keyed
    and retains no inputs, so nothing signed says what they were. Beside it the
    producer puts an `inputs.jsonl` holding what the attester did sign.

    Measured on 1a06141, and on the public tree: `arrival` read "every one of
    the 3 rows carries an input that ['customer'] signed as received", the
    verdict was ESTABLISHED at exit 0, and the same output noted that
    `inputs.jsonl` is a file the record does not name and says nothing about.
    """
    d, log = build(world, f"swapped-{salt[0]}", seen=INPUTS[:3], decided=SWAPPED, keyed=True, retain_inputs=False, retain_arrivals=False)
    assert arrival_state(world, d, arrival_log=log)[0] == "unknown"        # no inputs at all: cannot be recomputed
    _inputs_file(d, salt, INPUTS[:3])
    state, verdict, detail = arrival_state(world, d, arrival_log=log)
    assert (state, verdict) == ("unknown", 1), (state, verdict, detail)
    assert "keyed digest" in detail, detail


def test_an_input_that_recomputes_its_keyed_row_is_evidence_and_shows_what_did_not_arrive(world):
    """The same record with the inputs its rows do cover. Now the plain digest
    can be recomputed, and it is not the one the attester signed."""
    d, log = build(world, "swapped-true-inputs", seen=INPUTS[:3], decided=SWAPPED, keyed=True, retain_inputs=False, retain_arrivals=False)
    _inputs_file(d, SALT, SWAPPED)
    state, _, detail = arrival_state(world, d, arrival_log=log)
    assert state == "failed" and "is not what arrived" in detail, (state, detail)


def test_inputs_handed_over_beside_a_keyed_record_establish_arrival_when_they_are_the_rows(world):
    """A record that retains no inputs, and its producer discloses them to this
    reader with the salt. Each recomputes its row's keyed digest, which the
    chain and the signature cover, so they are the rows' inputs whether or not
    the record names the file."""
    d, log = build(world, "disclosed", seen=INPUTS[:3], decided=INPUTS[:3], keyed=True, retain_inputs=False, retain_arrivals=False)
    _inputs_file(d, SALT, INPUTS[:3])
    assert arrival_state(world, d, arrival_log=log)[0] == "established"


def test_retained_inputs_swapped_after_signing_are_not_arrival_evidence(world):
    """The record does retain its inputs here, so `retained` fails. `arrival`
    said established beside it, about inputs the rows do not cover."""
    d, log = build(world, "swapped-after", seen=INPUTS[:3], decided=SWAPPED, keyed=True, retain_arrivals=False)
    _inputs_file(d, SALT, INPUTS[:3])
    state, verdict, _ = arrival_state(world, d, arrival_log=log)
    assert state == "unknown" and verdict == 2, (state, verdict)           # 2: `retained` has failed


@pytest.mark.parametrize("first_line", ['{"seq": 1, "input": 1}', '{"salt": "zz"}', '{"salt": 7}', '{"salt": "00", "more": 1}', "[]"])
def test_keyed_rows_and_an_inputs_file_with_no_salt_line_cannot_be_recomputed(world, first_line):
    d, log = build(world, "no-salt", seen=INPUTS[:3], decided=INPUTS[:3], keyed=True, retain_inputs=False, retain_arrivals=False)
    (d / "inputs.jsonl").write_text(first_line + "\n" + "".join(json.dumps({"seq": i, "input": x}) + "\n" for i, x in enumerate(INPUTS[:3], start=1)))
    state, _, detail = arrival_state(world, d, arrival_log=log)
    assert state == "unknown" and "salt" in detail, (state, detail)


# --- a restarted attester ------------------------------------------------

def _attester(world, log):
    return arrive.Attester(log, key_id="customer", private_key_pem=world["keys"]["customer"])


def test_a_restarted_attester_continues_its_numbering(world):
    """A restart is an ordinary event. Numbering from 1 again gave [1, 2, 3, 1, 2],
    which `accounted` fails as two arrivals numbered 1: honest operation
    producing the signature of tampering."""
    log = world["tmp"] / "restart.log.jsonl"
    att = _attester(world, log)
    first = [att.arrive(x) for x in INPUTS[:3]]
    att.close()
    att = _attester(world, log)
    second = [att.arrive(x) for x in INPUTS[3:5]]
    att.close()
    assert [a["arrival_seq"] for a in first + second] == [1, 2, 3, 4, 5]
    assert [a["arrival_seq"] for a in arrive.load(log)] == [1, 2, 3, 4, 5]
    rows = [{"seq": i, "ext": {arrive.EXT_KEY: i}} for i in range(1, 6)]
    state, detail, rng = arrive.accounted(arrive.load(log), rows, from_attester=True)
    assert state == "established", detail
    assert rng == {"first": 1, "last": 5, "accounted": 5}


def test_a_log_that_is_not_a_contiguous_run_from_1_is_refused(world):
    log = world["tmp"] / "gap.log.jsonl"
    att = _attester(world, log)
    arrivals = [att.arrive(x) for x in INPUTS[:3]]
    att.close()
    log.write_text("".join(json.dumps(a, sort_keys=True) + "\n" for a in (arrivals[0], arrivals[2])))
    with pytest.raises(arrive.LogNotContinuable):
        _attester(world, log)
    log.write_text("".join(json.dumps(a, sort_keys=True) + "\n" for a in arrivals[1:]))
    with pytest.raises(arrive.LogNotContinuable):
        _attester(world, log)
    log.write_text(json.dumps(arrivals[0], sort_keys=True) + "\n" + json.dumps({"kind": "something-else"}) + "\n")
    with pytest.raises(arrive.LogNotContinuable):
        _attester(world, log)


def test_a_write_cut_short_by_a_stop_is_dropped_and_the_count_continues(world):
    """`arrive` returns only after the line and its newline are flushed, so a
    torn final line was never handed to anyone and no row can name it."""
    log = world["tmp"] / "torn.log.jsonl"
    att = _attester(world, log)
    [att.arrive(x) for x in INPUTS[:2]]
    att.close()
    with open(log, "a", encoding="utf-8") as f:
        f.write('{"arrival_seq": 3, "input_dig')
    att = _attester(world, log)
    assert att.arrive(INPUTS[2])["arrival_seq"] == 3
    att.close()
    assert [a["arrival_seq"] for a in arrive.load(log)] == [1, 2, 3]


def test_a_complete_final_line_without_a_newline_is_refused(world):
    """Not a torn write: `arrive` writes the newline with the line, so a
    complete arrival without one was not written by this attester."""
    log = world["tmp"] / "nonl.log.jsonl"
    att = _attester(world, log)
    arrivals = [att.arrive(x) for x in INPUTS[:2]]
    att.close()
    log.write_text(json.dumps(arrivals[0], sort_keys=True) + "\n" + json.dumps(arrivals[1], sort_keys=True))
    with pytest.raises(arrive.LogNotContinuable):
        _attester(world, log)
