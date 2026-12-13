"""The registry is asked about the hash of the document in hand, computed, never about the hash the document states.

A registry may go on honouring a revoked key for single documents, each named
by its payload hash (`trusted_after_revocation`). A signature is over the
payload, and the `payload_hash` field is not part of the payload, so the field
can be set to anything without the signature noticing. The record, a receipt
and a witness statement were each compared with the hash of their payload
before the registry was asked. A decider attestation and an input arrival were
not: whoever held a revoked key could sign a new one, state the hash of an old
document the registry still trusted, and be honoured. With a decider key that
gave `invocation` established and ESTABLISHED over rows signed after the
revocation.

The specification now says this of every signed document (section 7), and
each of the five is held here: the last two tests are for the receipt and the
witness statement, which were right and had nothing holding them. A verifier
written from the specification as it was asked the registry about a receipt's
stated hash, and reported an honest record incomplete on the word of a
revoked key; `conformance/verifier` carries that case.

Breaking this: ask the registry about `a.get("payload_hash")` without first
comparing it with `payload_hash(a)`.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import tools.arrive as arrive  # noqa: E402
from dr import attest, receipts, witness  # noqa: E402
from dr.emit import Run, check_arrival  # noqa: E402
from dr.rows import load_rows  # noqa: E402
from dr.signing import generate_private_key_pem, payload_hash, public_key_pem, sign_record  # noqa: E402
from dr.verify import ESTABLISHED, FAILED, verify_directory  # noqa: E402
from emitters import toolgate  # noqa: E402

from conftest import states  # noqa: E402

POLICY = {"tools": {"echo": {"args": {"text": "string"}}}}


def _registry(path: Path, key_id: str, pem: bytes, *, revoked_but_trusting=None) -> Path:
    entry = {"key_id": key_id, "status": "active", "public_key_pem": public_key_pem(pem)}
    if revoked_but_trusting is not None:
        entry.update(status="revoked", trusted_after_revocation=list(revoked_but_trusting))
    path.write_text(json.dumps({"registry_version": 1, "keys": [entry]}))
    return path


def _items(n: int, text: str):
    return [{"tool": "echo", "args": {"text": f"{text} {i}"}} for i in range(n)]


def _attested(directory: Path, producer: bytes, gate: bytes, items) -> Path:
    decider = toolgate.Decider(POLICY)
    run = Run(directory, decider_id=toolgate.DECIDER_ID, decider_version=toolgate.DECIDER_VERSION, outcomes=toolgate.OUTCOMES, policy=POLICY,
              record_id=directory.name, signing_key_id="producer", private_key_pem=producer, decider_key_id="gate", decider_private_key_pem=gate)
    for item in items:
        outcome, reason, ext = decider.decide(item)
        run.decide(item, outcome, reason, ts="2026-10-20T00:00:00Z", ext=ext, enforcing=decider.enforcing())
    run.close(issued_at="2026-10-20T00:01:00Z")
    return directory


def _restate(directory: Path, name: str, stated: str, producer: bytes) -> None:
    """Every document in a retained file made to state `stated` as its hash, and the record signed again over the file as it now is."""
    p = directory / name
    docs = [json.loads(l) for l in p.read_text().splitlines()]
    for d in docs:
        d["payload_hash"] = stated
    p.write_text("".join(json.dumps(d, sort_keys=True) + "\n" for d in docs))
    record = json.loads((directory / "record.json").read_text())
    record["retained"][name] = "sha256:" + hashlib.sha256(p.read_bytes()).hexdigest()
    (directory / "record.json").write_text(json.dumps(sign_record(record, producer), indent=2, sort_keys=True) + "\n")


def test_a_revoked_decider_key_is_not_honoured_for_an_attestation_that_states_a_trusted_ones_hash(tmp_path):
    producer, gate = generate_private_key_pem(), generate_private_key_pem()
    old = _attested(tmp_path / "old", producer, gate, _items(1, "before the key was lost"))
    new = _attested(tmp_path / "new", producer, gate, _items(3, "signed with the lost key"))
    trusted = attest.load(old / attest.ATTESTATIONS_FILE, old)[0]["payload_hash"]
    preg = _registry(tmp_path / "producer.json", "producer", producer)
    dreg = _registry(tmp_path / "decider.json", "gate", gate, revoked_but_trusting=[trusted])
    # What revocation with one trusted document is for: the old record still stands, the new one does not.
    assert states(verify_directory(old, preg, decider_registry=dreg))["invocation"] == "established"
    assert states(verify_directory(new, preg, decider_registry=dreg))["invocation"] == "failed"
    _restate(new, attest.ATTESTATIONS_FILE, trusted, producer)
    report = verify_directory(new, preg, decider_registry=dreg)
    assert states(report)["retained"] == "established"  # the producer's record is consistent with the altered file
    assert states(report)["invocation"] == "failed" and report.verdict == FAILED
    assert "payload_hash is not the hash of its payload" in next(p["detail"] for p in report.properties if p["property"] == "invocation")
    assert verify_directory(old, preg, decider_registry=dreg).verdict == ESTABLISHED


def test_the_gate_refuses_an_arrival_that_states_a_trusted_ones_hash(tmp_path):
    customer = generate_private_key_pem()
    attester = arrive.Attester(tmp_path / "log.jsonl", key_id="customer", private_key_pem=customer)
    old_input, new_input = _items(1, "arrived before the key was lost")[0], _items(1, "never arrived")[0]
    old, new = attester.arrive(old_input), attester.arrive(new_input)
    attester.close()
    registry = json.loads(_registry(tmp_path / "customer.json", "customer", customer, revoked_but_trusting=[old["payload_hash"]]).read_text())
    assert check_arrival(old, old_input, registry) == (True, "")
    assert check_arrival(new, new_input, registry)[0] is False
    forged = dict(new, payload_hash=old["payload_hash"])
    ok, why = check_arrival(forged, new_input, registry)
    assert ok is False and "payload_hash is not the hash of its payload" in why


def test_the_verifier_fails_an_arrival_that_states_a_trusted_ones_hash(tmp_path):
    producer, customer = generate_private_key_pem(), generate_private_key_pem()
    attester = arrive.Attester(tmp_path / "log.jsonl", key_id="customer", private_key_pem=customer)
    old = attester.arrive(_items(1, "arrived before the key was lost")[0])
    items = _items(2, "decided after")
    arrivals = [attester.arrive(x) for x in items]
    attester.close()
    decider = toolgate.Decider(POLICY)
    d = tmp_path / "run"
    run = Run(d, decider_id=toolgate.DECIDER_ID, decider_version=toolgate.DECIDER_VERSION, outcomes=toolgate.OUTCOMES, policy=POLICY,
              record_id="run", signing_key_id="producer", private_key_pem=producer)
    for item, a in zip(items, arrivals):
        outcome, reason, ext = decider.decide(item)
        run.decide(item, outcome, reason, ts="2026-10-20T00:00:00Z", ext={**(ext or {}), arrive.EXT_KEY: a["arrival_seq"]}, enforcing=decider.enforcing())
    run.close(issued_at="2026-10-20T00:01:00Z")
    rows = load_rows(d / "decisions.jsonl", d)
    preg = json.loads(_registry(tmp_path / "producer.json", "producer", producer).read_text())
    live = json.loads(_registry(tmp_path / "live.json", "customer", customer).read_text())
    revoked = json.loads(_registry(tmp_path / "revoked.json", "customer", customer, revoked_but_trusting=[old["payload_hash"]]).read_text())
    assert arrive.check(arrivals, rows, d, live, preg)[0] == "established"
    assert arrive.check(arrivals, rows, d, revoked, preg)[0] == "failed"
    forged = [dict(a, payload_hash=old["payload_hash"]) for a in arrivals]
    state, detail = arrive.check(forged, rows, d, revoked, preg)
    assert state == "failed" and "payload_hash is not the hash of its payload" in detail
    assert all(a["payload_hash"] == payload_hash(a) for a in arrivals)


def _plain_run(directory: Path, producer: bytes, n: int) -> Path:
    decider = toolgate.Decider(POLICY)
    run = Run(directory, decider_id=toolgate.DECIDER_ID, decider_version=toolgate.DECIDER_VERSION, outcomes=toolgate.OUTCOMES, policy=POLICY,
              record_id=directory.name, signing_key_id="producer", private_key_pem=producer)
    for item in _items(n, "decided"):
        outcome, reason, ext = decider.decide(item)
        run.decide(item, outcome, reason, ts="2026-10-20T00:00:00Z", ext=ext, enforcing=decider.enforcing())
    run.close(issued_at="2026-10-20T00:01:00Z")
    return directory


def test_a_revoked_key_cannot_refute_a_record_with_a_receipt_that_states_a_trusted_ones_hash(tmp_path):
    # The receipt issuer's key is lost and revoked; one receipt it issued before is still trusted by hash. Its
    # holder signs a receipt for a decision the record never had and states the trusted hash. Honoured, that
    # receipt is evidence the record is missing a decision.
    producer, issuer = generate_private_key_pem(), generate_private_key_pem()
    d = _plain_run(tmp_path / "run", producer, 3)
    rows = load_rows(d / "decisions.jsonl", d)
    common = dict(record_id="run", stream_id=None, first_decision=1, signing_key_id="issuer", private_key_pem=issuer)
    old = receipts.issue(rows[0], **common)
    never_decided = dict(rows[-1], seq=len(rows) + 1)
    new = receipts.issue(never_decided, **common)
    registry = {"registry_version": 1, "keys": [
        {"key_id": "producer", "status": "active", "public_key_pem": public_key_pem(producer)},
        {"key_id": "issuer", "status": "revoked", "public_key_pem": public_key_pem(issuer), "trusted_after_revocation": [old["payload_hash"]]}]}
    (tmp_path / "registry.json").write_text(json.dumps(registry))

    def verdict_with(receipt):
        (tmp_path / "receipt.json").write_text(json.dumps(receipt))
        report = verify_directory(d, tmp_path / "registry.json", receipt_paths=[tmp_path / "receipt.json"])
        return states(report), next(p["detail"] for p in report.properties if p["property"] == "receipts")

    assert verdict_with(old)[0]["receipts"] == "established"       # what trusting one document by hash is for
    assert verdict_with(new)[0]["receipts"] == "failed"            # the key is revoked and this hash is not listed
    st, detail = verdict_with(dict(new, payload_hash=old["payload_hash"]))
    assert st["receipts"] == "failed" and "payload_hash does not recompute" in detail
    assert st["completeness"] != "failed"                          # the record is not refuted by it


def test_a_revoked_witness_key_is_not_honoured_for_a_statement_that_states_a_trusted_ones_hash(tmp_path):
    producer, auditor = generate_private_key_pem(), generate_private_key_pem()
    old_record = json.loads((_plain_run(tmp_path / "old", producer, 1) / "record.json").read_text())
    new_record = json.loads((_plain_run(tmp_path / "new", producer, 2) / "record.json").read_text())
    old = witness.countersign(old_record["payload_hash"], witness_key_id="auditor", private_key_pem=auditor, witnessed_at="2026-10-20T00:02:00Z")
    new = witness.countersign(new_record["payload_hash"], witness_key_id="auditor", private_key_pem=auditor, witnessed_at="2026-10-20T00:03:00Z")
    preg = json.loads(_registry(tmp_path / "producer.json", "producer", producer).read_text())
    wreg = json.loads(_registry(tmp_path / "witnesses.json", "auditor", auditor, revoked_but_trusting=[old["payload_hash"]]).read_text())
    assert witness.check(old, old_record, wreg, preg)[0] == "established"
    assert witness.check(new, new_record, wreg, preg)[0] == "failed"
    state, detail = witness.check(dict(new, payload_hash=old["payload_hash"]), new_record, wreg, preg)
    assert state == "failed" and "payload_hash does not recompute" in detail
