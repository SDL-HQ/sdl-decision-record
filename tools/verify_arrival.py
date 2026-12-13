"""The reference verifier plus one property, `arrival`, without changing `dr/`.

    python3 tools/verify_arrival.py <run> --registry R.json \
        --attester-registry A.json [--decider-registry D.json] [--arrival-log L.jsonl] [--json]

Two properties. `arrival` reads like `invocation` (SPEC §15):

  n/a         no arrivals are retained and none were supplied: not claimed.
  unknown     arrivals are retained but `retained` is not established in this
              copy; no attester registry was given; a keyed row's plain digest
              cannot be recomputed; or the attester key is a producer or
              decider key.
  failed      a row names no arrival, two rows name one, a named arrival is
              absent, a retained input is not what arrived, or a signature does
              not verify.
  established every row names an arrival that an honoured attester key, held
              by neither the producer nor the decider, signed over that row's
              input.

`arrivals_accounted` judges the range the rows name: every arrival the
attester logged between the first and last named has a row, or the record
omitted a decision the attester can show it received. Established only from
the attester's own copy; unknown from the record's; failed from either when
an arrival in the range has no row. `--prior-run` extends the range back to the
prior record's last arrival, closing the seam of a stream. The directory given
is used only when its record is the one this record names as its predecessor
and its ledger is the one that record signs; otherwise the seam is unknown.

An arrival log supplied from outside (`--arrival-log`, the attester's own copy)
is checked instead of the retained one when the record retains none, and must
be the same bytes when both exist: the attester's copy and the producer's copy
disagreeing is a failure, not a choice between them.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import tools.arrive as arrive  # noqa: E402
from dr.registry import load_registry  # noqa: E402
from dr.rows import load_rows, verify_chain  # noqa: E402
from dr.stream import link_check  # noqa: E402
from dr.verify import RECORD_FILE, SUPPLIED_FILE_FAULTS, Report, verify_directory  # noqa: E402
from dr.assurance import assess  # noqa: E402
from dr.canonical import digest_obj, inside, one_line, loads as strict_loads  # noqa: E402
from dr.canonical import ReaderDeclined, read_named  # noqa: E402
from dr.canonical import read_argument  # noqa: E402
from dr.record import POLICY_FILE  # noqa: E402
from dr import cli  # noqa: E402
from dr.output import block, document, line, lines  # noqa: E402


def _the_records_ledger(directory: Path, record: Dict[str, Any]) -> Path:
    """The ledger the record names, inside the directory the reader gave.

    This tool reads it three times and `dr/verify.py` reads it once with a
    containment guard that was never copied here, and this tool never re-applies
    `record_defects` either -- it reloads record.json itself. So a record naming
    `../OUTSIDE/secret.jsonl` had that file read and its contents reported, and
    an absolute path read that. `read_jsonl` refuses anything that is not a
    regular file, which stops a link, a FIFO and a device; it cannot know what
    directory the path was supposed to stay in, so that part is here.
    """
    name = record.get("ledger", {}).get("path") if isinstance(record.get("ledger"), dict) else None
    if not isinstance(name, str) or not name:
        raise ValueError(f"the record's ledger path is {name!r}")
    p = directory / name
    if not inside(directory, p):
        raise ValueError(f"the record names ledger {one_line(name)!r} and it is not inside this directory")
    return p


def _digest(p: Path) -> str:
    return "sha256:" + hashlib.sha256(read_argument(p)).hexdigest()


def _policy_requires_arrival(report: Report, directory: Path, record: Dict[str, Any]):
    """(required, rows under the policy that name no arrival), from the policy the record retains.

    A file called `policy.json` is the record's policy only when the record
    names it and `retained` is established in this copy: then its bytes are
    the ones the record signed a digest of. A row is under it only when the
    row's policy digest is this policy's. Read by name alone, a file anyone
    put beside a record that retains no policy failed a record that verifies.
    """
    retained = record.get("retained", {}) if isinstance(record, dict) else {}
    if POLICY_FILE not in retained or report.state("retained") != "established":
        return False, []
    # Read a second time, after `retained` read it. A fault here was caught as
    # "nothing to contradict" and the policy read as one that requires nothing,
    # which is the answer a producer who drops an arrival wants. It propagates
    # to the caller, which reports `arrival` unknown and says why.
    policy = strict_loads(read_named(directory, POLICY_FILE).decode("utf-8"))
    if not (isinstance(policy, dict) and policy.get("arrival") == "required"):
        return False, []
    under = digest_obj(policy)
    rows = load_rows(_the_records_ledger(directory, record), directory)
    unnamed = [r["seq"] for r in rows if r.get("policy_digest") == under
               and not (isinstance(r.get("ext"), dict) and isinstance(r["ext"].get(arrive.EXT_KEY), int))]
    return True, unnamed


def _the_predecessors_rows(record: Dict[str, Any], prior: Path):
    """(rows, "") when `prior` holds the record this one names as its
    predecessor and the ledger that record signs; (None, why) when it does not.

    `--prior-run` took any directory. Its ledger was loaded with no check that
    the record beside it was this record's predecessor, or that the ledger was
    the one that record signs, and its last named arrival became the lower
    bound of the range. Measured at 39b430d: a record that left arrival 3 out of
    a range of 2 to 5 is `arrivals_accounted: failed` alone, and `established`
    "between 4 and 5" when given an unrelated record whose rows name arrival 3.

    The link is the one `dr.verify --prior` checks, by the same function: this
    record's `prev_record_hash` is the hash of the prior's fields, and those
    fields include the terminal hash and row count of its ledger. So a ledger
    that re-derives to them is the one this record's signer named, and no
    signature of the prior's own is needed to say so. Both files are read once
    and what is checked is what is used.
    """
    try:
        prior_record = strict_loads(read_named(prior, RECORD_FILE).decode("utf-8"))
    except ReaderDeclined as exc:
        return None, f"this reader declined to read the prior record: {exc}"
    except SUPPLIED_FILE_FAULTS as exc:
        return None, f"the prior record could not be read: {exc}"
    try:
        state, reasons = link_check(record, prior_record)
    except SUPPLIED_FILE_FAULTS as exc:  # the shape of either; anything else is the verifier's and propagates
        return None, f"the prior supplied could not be checked against: {type(exc).__name__}: {exc}"
    if state != "established":
        return None, "the prior supplied is not the record this one names as its predecessor: " + "; ".join(reasons)
    try:
        prior_rows = load_rows(_the_records_ledger(prior, prior_record), prior)
        terminal = verify_chain(prior_rows)
        signed = (prior_record["ledger"]["terminal_hash"], prior_record["ledger"]["row_count"])
    except ReaderDeclined as exc:
        return None, f"this reader declined to read the prior record's ledger: {exc}"
    except SUPPLIED_FILE_FAULTS as exc:  # RowError and UnknownRowVersion are ValueErrors
        return None, f"the prior record's ledger could not be read as the one it signs: {exc}"
    if (terminal, len(prior_rows)) != signed:
        return None, "the prior record's ledger does not re-derive to the terminal hash and row count the prior record signs"
    return prior_rows, ""


def add_arrival(report: Report, directory: Path, *, registry: Optional[Path], attester_registry: Optional[Path],
                decider_registry: Optional[Path], arrival_log: Optional[Path], prior: Optional[Path] = None) -> None:
    def not_judged(why: str) -> None:
        report.add("arrival", "unknown", why)
        report.add("arrivals_accounted", "unknown", "arrival was not judged, so the range the rows name cannot be trusted")

    # The reference verifier has read this file and judged it. This tool reads
    # it again, and with the reader's limit below the record's size that second
    # read was the one place the limit was not a property's state: `dr.verify`
    # gave NOT ESTABLISHED at exit 1 and this tool said "a fault in the
    # verifier" at exit 3, on one record under one limit.
    try:
        record = strict_loads(read_named(directory, RECORD_FILE).decode("utf-8"))
    except ReaderDeclined as exc:
        return not_judged(f"this reader declined to read {RECORD_FILE}: {exc}")
    retained = record.get("retained", {}) if isinstance(record, dict) else {}
    in_record = arrive.ARRIVALS_FILE in retained
    # A policy that requires an arrival for every input (section 16.8) is under the
    # policy digest, so a row under it that names no arrival contradicts the record
    # itself, whether or not any arrival file is in hand.
    try:
        required, unnamed = _policy_requires_arrival(report, directory, record)
    except ReaderDeclined as exc:
        return not_judged(f"this reader declined to read a file it needed, so whether the policy requires an arrival is not known: {exc}")
    except SUPPLIED_FILE_FAULTS as exc:
        return not_judged(f"the retained policy or the rows could not be read again, so whether the policy requires an arrival is not known: {exc}")
    if required and unnamed:
        report.add("arrival", "failed", f"the policy requires an arrival for every input and {len(unnamed)} row(s) name none (seq {unnamed[:6]}{'…' if len(unnamed) > 6 else ''}): the gate under this policy decides nothing without one, so these rows were not written by it")
        report.add("arrivals_accounted", "unknown", "arrival is failed, so the range the rows name cannot be trusted")
        return
    if not in_record and arrival_log is None:
        report.add("arrival", "n/a", "not claimed: no input arrivals are retained and none were supplied, so the retained inputs are the producer's word on what arrived" + (" (the policy requires one per input, and every row names one)" if required else ""))
        report.add("arrivals_accounted", "n/a", "no arrivals, so nothing to account for")
        return
    if in_record and report.state("retained") != "established":
        report.add("arrival", "unknown", f"arrivals are retained and retained is {report.state('retained')} in this copy, so they cannot be read as what was signed")
        return
    if in_record and arrival_log is not None:
        # The attester's copy is a file this reader named. One that cannot be
        # read is not one that differs, and it is not one that was not given.
        try:
            theirs = _digest(arrival_log)
        except ReaderDeclined as exc:
            report.add("arrival", "unknown", f"this reader declined to read the attester's copy of the log, so it was not compared with the copy the record retains: {exc}")
            return
        except SUPPLIED_FILE_FAULTS as exc:
            report.add("arrival", "unknown", f"the attester's copy of the log could not be read, so it was not compared with the copy the record retains: {exc}")
            return
        if theirs != retained[arrive.ARRIVALS_FILE]:
            report.add("arrival", "failed", "the attester's copy of the log and the copy the record retains are different bytes")
            return
    if attester_registry is None:
        report.add("arrival", "unknown", "arrivals are present and no --attester-registry was given, so the attester's key cannot be resolved")
        return
    try:
        # The record's own copy is a file the record names, so it is read
        # beneath the record's directory, as `retained` read it. It was read as
        # a path this reader was given, which follows a link: one name, checked
        # by one rule and then read by another.
        arrivals = arrive.load(directory / arrive.ARRIVALS_FILE, root=directory) if in_record else arrive.load(arrival_log)
        rows = load_rows(_the_records_ledger(directory, record), directory)
        areg = load_registry(attester_registry)
        preg = load_registry(registry) if registry else None
        dreg = load_registry(decider_registry) if decider_registry else None
    except ReaderDeclined as exc:
        report.add("arrival", "unknown", f"this reader declined to read a file it needed: {exc}")
        return
    except SUPPLIED_FILE_FAULTS as exc:  # anything else is the verifier's own fault, and reaches the guard
        report.add("arrival", "unknown", f"the arrivals, rows or a registry could not be read: {exc}")
        return
    state, detail = arrive.check(arrivals, rows, directory, areg, preg, dreg)
    if arrival_log is not None and not in_record:
        detail += " (from the attester's own log, not the record)"
    report.add("arrival", state, detail)
    # arrivals_accounted: only meaningful once every row's arrival is established.
    if state != "established":
        report.add("arrivals_accounted", "unknown", f"arrival is {state}, so the range the rows name cannot be trusted")
        return
    prior_rows, not_the_predecessor = None, ""
    if prior is not None:
        prior_rows, not_the_predecessor = _the_predecessors_rows(record, prior)
    # A prior that was given and cannot be used is passed on as the reason, not
    # dropped: the range alone is what no prior at all would get, and the seam
    # was asked about. `accounted` reports a failure of the range the rows name
    # first, which is true whatever the prior turns out to be.
    a_state, a_detail, rng = arrive.accounted(arrivals, rows, from_attester=arrival_log is not None,
                                              prior_rows=prior_rows, prior_not_usable=not_the_predecessor)
    report.add("arrivals_accounted", a_state, a_detail)
    if rng is not None:
        # The bounds are a field beside the state, not only words in the detail.
        report.properties[-1]["range"] = rng


def main(argv=None) -> int:
    """The whole command, rendering and output included, under one guard."""
    try:
        return _main(argv)
    except Exception as exc:  # noqa: BLE001 — a fault in the verifier must not exit with a verdict's code
        line(f'VERIFIER ERROR: {type(exc).__name__}: {exc} -- a fault in the verifier, not a verdict about the record; nothing was judged', to=sys.stderr)
        return 3


def _main(argv=None) -> int:
    ap = cli.Parser(description=__doc__.splitlines()[0])   # a usage error is 3, not this tool's FAILED
    ap.add_argument("run_directory")
    ap.add_argument("--registry", required=True)
    ap.add_argument("--attester-registry", default=None)
    ap.add_argument("--decider-registry", default=None)
    ap.add_argument("--arrival-log", default=None, help="the attester's own copy of its log")
    ap.add_argument("--prior-run", default=None, help="the prior record's directory in this record's stream, to close the seam")
    ap.add_argument("--replay", default=None)
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--assurance", action="store_true", help="also state the assurance level the properties reach (A0-A4), after the table (SPEC §9.1)")
    a = ap.parse_args(argv)
    directory = Path(a.run_directory)
    try:
        # With a prior in hand the link to it is judged here as well, by the
        # reference verifier, so `stream` does not read "pass --prior" beside a
        # range that was taken from one.
        report = verify_directory(directory, Path(a.registry), replay_module=a.replay,
                                  prior_record=Path(a.prior_run) / RECORD_FILE if a.prior_run else None,
                                  decider_registry=Path(a.decider_registry) if a.decider_registry else None)
    except RecursionError:
        line(f'could not read {directory}: {RECORD_FILE} is nested more deeply than this reader parses', to=sys.stderr)
        return 3
    except (OSError, ValueError) as exc:  # NotJSON is a ValueError
        line(f'could not read {directory}: {exc}', to=sys.stderr)
        return 3
    except Exception as exc:  # noqa: BLE001 — a fault in the verifier must not exit with a verdict's code
        line(f'VERIFIER ERROR: {type(exc).__name__}: {exc} -- a fault in the verifier, not a verdict about the record; nothing was judged', to=sys.stderr)
        return 3
    try:
        add_arrival(report, directory, registry=Path(a.registry), attester_registry=Path(a.attester_registry) if a.attester_registry else None,
                    decider_registry=Path(a.decider_registry) if a.decider_registry else None,
                    arrival_log=Path(a.arrival_log) if a.arrival_log else None,
                    prior=Path(a.prior_run) if a.prior_run else None)
    except Exception as exc:  # noqa: BLE001
        line(f'VERIFIER ERROR: {type(exc).__name__}: {exc} -- a fault in the verifier, not a verdict about the record; nothing was judged', to=sys.stderr)
        return 3
    if a.json:
        out = {"verdict": report.verdict, "properties": report.properties}
        if a.assurance:  # beside the properties, and carrying them (dr/assurance.py)
            out["assurance"] = assess(report.all_properties())
        document(out, indent=1)
    else:
        lines(report.to_lines(directory, assurance=a.assurance))
    return report.verdict


if __name__ == "__main__":
    raise SystemExit(main())
