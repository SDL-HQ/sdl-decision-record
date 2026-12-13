"""The one command-line wrapper every emitter shares.

An emitter module provides DECIDER_ID, DECIDER_VERSION, OUTCOMES and a
Decider class with decide(input) -> (outcome, reason, ext). This wrapper reads
an inputs file, runs the decider over it in order, writes the ledger through
dr.emit and signs the record. The inputs file holds one JSON object per line:

    {"ts": "2026-10-18T00:00:00Z", "input": {...}, "label": "ALLOW"}

`label` is optional and, if present on any line, must be present on every
line; the rows then support the benchmark profile. `ts` is the time the
decision is recorded as having been made; taking it from the input rather than
the clock is what makes an example run reproduce byte for byte.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from types import ModuleType

from dr.canonical import NotAnInput, canonical_input, read_jsonl, loads, loads_input
from dr.canonical import read_argument
from dr.emit import Run
from dr.signing import payload_hash
from dr import cli
from dr.child import EngineDied, EngineTimeout
from dr.output import block, document, line  # noqa: E402
#: This producer's exit codes. 0 is a record written; 2 is a refusal to write
#: one, which is what every `cli.refuse` below carries. 3 is a usage error, from
#: `cli.Parser`. A refusal used to `raise SystemExit("<message>")`, which exits
#: 1 whatever 1 meant here, and nothing here meant anything by 1.
WROTE_A_RECORD, REFUSED = 0, 2
#: The reason a decider gives a request its engine could not evaluate.
NOT_EVALUATED = "request-invalid"


def run_emitter(mod: ModuleType, argv=None) -> int:
    ap = cli.Parser(description=f"Emit a decision record with {mod.DECIDER_ID}@{mod.DECIDER_VERSION}.")
    ap.add_argument("--policy", required=True, help="policy JSON file")
    ap.add_argument("--inputs", required=True, help="inputs JSONL file")
    ap.add_argument("--out", required=True, help="run directory to create")
    ap.add_argument("--key", required=True, help="Ed25519 private key PEM")
    ap.add_argument("--key-id", required=True, help="registry key id the record will name")
    ap.add_argument("--record-id", required=True)
    ap.add_argument("--issued-at", default=None, help="UTC time to sign the record as; default now")
    ap.add_argument("--profile", default=None, choices=["production", "benchmark"], help="assert the intended profile; the rows must support it")
    ap.add_argument("--no-retain-inputs", action="store_true")
    ap.add_argument("--no-ext", action="store_true", help="do not write the decider's ext block to the rows (SPEC §14)")
    ap.add_argument("--keyed", action="store_true", help="row version 2: keyed input digests, salt kept in inputs.jsonl (SPEC §14)")
    ap.add_argument("--salt", default=None, help="hex salt for --keyed; default 32 random bytes. Only for reproducible examples")
    ap.add_argument("--stream", default=None, metavar="ID:SEQ", help="format_version 2: this record's position in a stream (SPEC §12)")
    ap.add_argument("--prior", default=None, help="record.json of the previous record in the stream; required when SEQ > 1")
    ap.add_argument("--receipts", default=None, metavar="DIR", help="also sign a receipt per decision into DIR (SPEC §13)")
    ap.add_argument("--decider-key", default=None, help="Ed25519 private key PEM held by the decider: attest every decision as it is made (SPEC §15)")
    ap.add_argument("--decider-key-id", default=None, help="decider registry key id the attestations will name")
    ap.add_argument("--established-version", action="append", default=[], metavar="VERSION=DIGEST",
                    help="another version of the decider a conformance run established as agreeing in full, with the digest of that run's result (SPEC §8); repeatable")
    args = ap.parse_args(argv)

    try:
        policy = loads(read_argument(args.policy).decode("utf-8"))
    except ValueError as exc:
        cli.refuse(f"policy {args.policy}: {exc}", REFUSED)
    # The inputs are read as the verifier reads them, and refused as it would
    # refuse them: a duplicate member name decided here under one value would be
    # read under another by a reader that keeps the first (SEAMS.md).
    lines = []
    for n, text in read_jsonl(Path(args.inputs), argument=True):   # named on this command line
        try:
            lines.append(loads_input(text))
        except ValueError as exc:
            cli.refuse(f"input {len(lines) + 1} (line {n}): {exc}", REFUSED)
    key_pem = read_argument(args.key)
    stream = None
    if args.stream:
        sid, _, seq = args.stream.rpartition(":")
        seq = int(seq)
        if seq == 1:
            if args.prior:
                cli.refuse("--prior given for the first record of a stream", REFUSED)
            stream = {"stream_id": sid, "seq": 1, "prev_record_hash": None, "first_decision": 1}
        else:
            if not args.prior:
                cli.refuse("--prior is required when the stream seq is greater than 1", REFUSED)
            prior = loads(read_argument(args.prior).decode("utf-8"))
            pst = prior.get("stream")
            if pst is None or pst["stream_id"] != sid or pst["seq"] != seq - 1:
                cli.refuse(f"the prior record is not seq {seq - 1} of stream {sid!r}", REFUSED)
            if payload_hash(prior) != prior["payload_hash"]:
                cli.refuse("the prior record's payload_hash does not recompute from its own fields", REFUSED)
            stream = {"stream_id": sid, "seq": seq, "prev_record_hash": payload_hash(prior), "first_decision": pst["first_decision"] + prior["ledger"]["row_count"]}
    # Said before anything is decided. Run creates the folder and will not write
    # into one that is there, and left to it this was a traceback and exit 1,
    # which is not one of this producer's codes.
    if Path(args.out).exists():
        cli.refuse(f"{args.out} exists: a record is written to a folder this command creates, so name one that is not there", REFUSED)
    # An engine that ended or did not answer has decided nothing, and that is a
    # refusal to write a record, with this producer's code for one. It was a
    # traceback and exit 1.
    try:
        decider = mod.Decider(policy)
    except (EngineDied, EngineTimeout) as exc:
        cli.refuse(f"the policy was not read by the engine: {exc}", REFUSED)
    run = Run(
        Path(args.out),
        decider_id=mod.DECIDER_ID,
        decider_version=mod.DECIDER_VERSION,
        outcomes=mod.OUTCOMES,
        policy=policy,
        retain_inputs=not args.no_retain_inputs,
        retain_ext=not args.no_ext,
        keyed_digests=args.keyed,
        salt=bytes.fromhex(args.salt) if args.salt else None,
        stream=stream,
        record_id=args.record_id,
        signing_key_id=args.key_id,
        private_key_pem=key_pem,
        issue_receipts=bool(args.receipts),
        established_versions=[{"version": v.split("=", 1)[0], "evidence": v.split("=", 1)[1]} for v in args.established_version],
        decider_key_id=args.decider_key_id,
        decider_private_key_pem=read_argument(args.decider_key) if args.decider_key else None,
    )
    reasons = []
    for n, item in enumerate(lines, start=1):
        try:
            value = canonical_input(item["input"])  # the decider decides the value the digest covers (SPEC §2)
        except NotAnInput as exc:
            cli.refuse(f"input {n}: {exc}", REFUSED)
        try:
            outcome, reason, ext = decider.decide(value)
        except (EngineTimeout, EngineDied) as exc:
            cli.refuse(f"input {n}: {exc}; no record was written", REFUSED)
        reasons.append(reason)
        # Asked after the decision and before the row: what the decider says it
        # decided under, from its own state. Run.decide refuses on disagreement.
        enforcing = decider.enforcing() if hasattr(decider, "enforcing") else None
        run.decide(value, outcome, reason, ts=item.get("ts"), label=item.get("label"), ext=ext, enforcing=enforcing)
    record = run.close(issued_at=args.issued_at, profile=args.profile)
    if args.receipts:
        rdir = Path(args.receipts)
        rdir.mkdir(parents=True, exist_ok=True)
        for r in run.receipts:
            (rdir / f"receipt-{r['seq']:06d}.json").write_text(json.dumps(r, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    line(f'wrote {record} ({len(lines)} decisions' + (f', {len(run.receipts)} receipts in {args.receipts}' if args.receipts else '') + ')')
    if reasons and all(r == NOT_EVALUATED for r in reasons):
        # The record is written and is what was decided, so this is not a refusal
        # and the exit status is still 0. It is said because a run in which the
        # engine evaluated nothing prints the same count as one in which it
        # evaluated everything, and the usual cause is the policy, schema or
        # entities, not the requests.
        line(f"warning: all {len(reasons)} decisions are {NOT_EVALUATED}: the engine evaluated none of the requests. "
             "The rows' ext carries what it said.", to=sys.stderr)
    return 0
