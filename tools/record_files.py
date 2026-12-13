"""The rows, policy and inputs a record covers, for the tools that report on them.

A directory holds files; a record covers some of them. A tool that reports on
a record's decisions reads the ledger the record names and the policy and
inputs it retains by digest, or it reports nothing. `tools/rederive.py` and
`tools/corpus_coverage.py` both read through here, so that there is one place
where "the record's files" is decided.

This does not verify a record. It checks no signature, which needs a registry
and is the verifier's (`python3 -m dr.verify`).
"""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dr.canonical import NotCanonicalisable, digest_file, digest_obj, read_jsonl, loads as strict_loads  # noqa: E402
from dr.canonical import read_named  # noqa: E402
from dr.rows import RowError, UnknownRowVersion, is_keyed_digest, keyed_input_digest, verify_chain  # noqa: E402


class NotTheRecords(ValueError):
    """The files in the directory are not the ones the record covers."""


def the_records_own(run: Path):
    """The record, and the rows, policy and inputs it covers: (record, rows, policy, input lines).

    The tools that report on a record's rows read `decisions.jsonl`, `policy.json`
    and `inputs.jsonl` by those names and checked none of them against the record. A record names its
    ledger, and may name another file: a directory whose signed ledger said one
    thing and whose `decisions.jsonl` said another verified, and the re-derivation
    tool then reported that every outcome re-derived, about rows the record does
    not cover.

    So the ledger is the file the record names, its chain must end at the
    record's terminal hash over the record's row count, and the policy and the
    inputs must be the bytes the record retains by digest. It does not check
    the signature: that needs a registry and is the verifier's."""
    # record.json is the record's own file as much as its ledger is, and this read
    # sat outside every handler, so an unparseable one reached the tool's broad
    # guard and was announced as "a fault in the verifier". Same rule as below.
    try:
        record = strict_loads(read_named(run, "record.json").decode("utf-8"))
    except (OSError, ValueError, RecursionError) as exc:
        raise NotTheRecords(f"record.json is not the record's to read: {type(exc).__name__}: {exc}")
    ledger = record.get("ledger") if isinstance(record, dict) else None
    name = ledger.get("path") if isinstance(ledger, dict) else None
    if not isinstance(name, str) or not name or "/" in name or "\\" in name or name.startswith("."):
        raise NotTheRecords(f"the record's ledger path is {name!r}, which is not a bare file name")
    # A link, a line that is not JSON, a number with no canonical form: each is a
    # statement about the record's own ledger, so each is NotTheRecords and the
    # caller reports the record. Unwrapped, they reached the tool's broad guard
    # and were reported as "a fault in the verifier ... nothing was re-derived",
    # exit 3, which is our defect's exit code for the record's defect -- the same
    # rule as 5 against 6, read backwards.
    try:
        rows = [strict_loads(l) for _, l in read_jsonl(run / name, root=run)]
    except (ValueError, RecursionError) as exc:
        # One handler, not two: NotAFileOfItsOwn is a ValueError, so a separate
        # clause for it was dead code that a mutation could not reach.
        raise NotTheRecords(f"{name} is not the record's ledger to read: {type(exc).__name__}: {exc}")
    try:
        terminal = verify_chain(rows)
    except (RowError, UnknownRowVersion) as exc:
        raise NotTheRecords(f"{name} does not chain: {exc}")
    if terminal != ledger.get("terminal_hash") or len(rows) != ledger.get("row_count"):
        raise NotTheRecords(f"{name} is not the ledger the record covers: it ends at {terminal} over {len(rows)} rows, "
                            f"and the record names {ledger.get('terminal_hash')} over {ledger.get('row_count')}")
    retained = record.get("retained") if isinstance(record.get("retained"), dict) else {}
    for kept in ("policy.json", "inputs.jsonl"):
        if kept not in retained:
            raise NotTheRecords(f"the record does not retain {kept}, so there is nothing of the record's to read")
        try:
            digest = digest_file(run / kept, root=run)
        except (OSError, ValueError) as exc:
            # A retained name pointing at /dev/zero spun this tool forever and a
            # FIFO blocked it on open, until digest_file asked whether the path
            # is a regular file. The refusal is the record's defect, not ours.
            raise NotTheRecords(f"{kept} is not the record's to read: {type(exc).__name__}: {exc}")
        if digest != retained[kept]:
            raise NotTheRecords(f"{kept} in this directory is not the file the record retains by digest")
    # The two files are the record's by digest. That is a statement about their
    # bytes, and everything after this line is about what the bytes say.
    #
    # Both parses sat outside every handler. A record that retains a policy
    # that is not JSON, or an input nested past what this reader parses, has
    # digests that match, so it got this far and the parse was raised to the
    # tool's broad guard: "VERIFIER ERROR ... a fault in the verifier", about a
    # file the record signed. Found on 29 November 2026 by the second
    # measurement of this branch, on a record whose inputs are 120,001 deep.
    try:
        policy = strict_loads(read_named(run, "policy.json").decode("utf-8"))
        lines = [strict_loads(l) for _, l in read_jsonl(run / "inputs.jsonl", root=run)]
    except (ValueError, RecursionError) as exc:
        raise NotTheRecords(f"the policy or the inputs the record retains cannot be read as JSON: {type(exc).__name__}: {exc}")
    if not isinstance(policy, dict) or not all(isinstance(l, dict) for l in lines):
        raise NotTheRecords("the policy the record retains is not a JSON object, or a line of its inputs is not one")
    _held_to_the_rows(rows, policy, lines)
    return record, rows, policy, lines


def _held_to_the_rows(rows, policy, lines) -> None:
    """Raise NotTheRecords unless the policy is the one the rows were decided
    under and each input is the one its row's digest is over.

    The record retains the two files by digest, and the check above holds the
    bytes to that. It does not hold them to the rows. A row carries the digest
    of the policy it was decided under and of its input, and those are what the
    chain covers. A record can retain a `policy.json` whose digest is not the
    one any row carries: `dr.verify` fails it on `retained`, and the tools that
    call this re-derived or measured against that file and reported on the rows
    as if it were theirs. This is the comparison `retained` makes, made here
    because these tools are run without the verifier in their path.
    """
    carried = {r.get("policy_digest") for r in rows}
    try:
        under = digest_obj(policy)
    except NotCanonicalisable as exc:
        raise NotTheRecords(f"the policy the record retains has no canonical form: {exc}")
    if under not in carried:
        raise NotTheRecords("the policy the record retains is not the policy its rows were decided under: "
                            f"its digest is {under} and the rows carry {sorted(str(c) for c in carried)}")
    # One of the digests the rows carry is not all of them. The tools that call
    # this evaluate or measure every row with the one policy returned, so rows
    # that name another were reported on under a policy that is not theirs.
    if len(carried) != 1:
        other = sum(1 for r in rows if r.get("policy_digest") != under)
        raise NotTheRecords(f"the rows were decided under {len(carried)} policies and the record retains one: "
                            f"{other} of the {len(rows)} rows name a policy that is not here")
    keyed = [is_keyed_digest(r.get("input_digest")) for r in rows]
    salt = None
    if any(keyed):
        first = lines[0] if lines else None
        if not (isinstance(first, dict) and set(first) == {"salt"} and isinstance(first["salt"], str)):
            raise NotTheRecords("the rows carry keyed digests and the retained inputs do not begin with the salt they are keyed with")
        try:
            salt = bytes.fromhex(first["salt"])
        except ValueError:
            raise NotTheRecords("the salt in the retained inputs is not hex")
        lines = lines[1:]
    if len(lines) != len(rows):
        raise NotTheRecords(f"the record retains {len(lines)} inputs for {len(rows)} rows")
    for row, item in zip(rows, lines):
        if item.get("seq") != row.get("seq") or "input" not in item:
            raise NotTheRecords(f"the retained inputs have no entry for seq {row.get('seq')} where its row is")
        try:
            digest = keyed_input_digest(salt, item["input"]) if is_keyed_digest(row.get("input_digest")) else digest_obj(item["input"])
        except NotCanonicalisable as exc:
            raise NotTheRecords(f"the retained input for seq {row.get('seq')} has no canonical form: {exc}")
        if digest != row.get("input_digest"):
            raise NotTheRecords(f"the retained input for seq {row.get('seq')} is not the one its row's digest is over")
