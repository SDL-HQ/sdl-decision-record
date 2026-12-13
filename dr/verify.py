"""Verify a decision record. Three-valued, per property, nothing taken on trust.

    python3 -m dr.verify <run directory> --registry <registry.json> [--replay <module>] [--json]

Properties, each reported as established / unknown / failed, or n/a when the
record's profile has no such property:

    document      the record has the shape of its format_version and its payload_hash recomputes
    signing_trust the registry honours the named key for this record
    signature     the signature verifies over the payload with that key
    chain         the ledger re-derives from GENESIS to the signed terminal hash,
                  with the signed row count
    decisions     counts, policy digests and decider recompute from the rows
    profile       the declared profile is the one the rows' content supports
    correctness   (benchmark profile only) agree/disagree recompute from labels
    retained      every retained file is present with its digest; inputs.jsonl
                  matches the rows' input digests; policy.json matches the rows'
                  policy digest
    replay        (only when --replay is given) re-deciding the retained inputs
                  with the named decider reproduces every outcome and reason
    stream        (format_version 2) the record links to the prior record given
                  with --prior; n/a without a stream block
    completeness  never established: a self-signed record cannot bound what its
                  producer did not write (SPEC §13). n/a unless a receipt given
                  with --receipt names a decision the record lacks, which fails it
    receipts      (only when --receipt is given) each receipt's decision is in the
                  record with the receipted row hash
    witness       (only when --witness is given) a key in --witness-registry
                  countersigned this record's payload_hash
    invocation    (only when attestations.jsonl is retained) every row carries
                  the decider's own signature over that decision, under a key
                  in --decider-registry that is not a producer key; n/a when
                  no attestations are retained

Verdict: FAILED if any applicable property failed; NOT ESTABLISHED if none
failed and any is unknown; ESTABLISHED otherwise. Exit 2 / 1 / 0. Exit 3 when
the directory cannot be read at all.

A file this reader declined to read is not in that last case. A lowered
DR_MAX_LEDGER_BYTES is the reader's own budget and says nothing about the
record, so every property that depended on the unread file is unknown, the
limit is named in the detail, and the verdict is NOT ESTABLISHED at exit 1.
It was exit 2 with `retained: failed` while the refusal was a ValueError, and
exit 3 once it was not.

Two rules this file is built around. Nothing is read from the record to decide
whether a check runs or what it found: the record supplies claims, the rows
supply facts, and a property is the comparison. And a check that could not be
performed is reported as unknown, with the reason, never as the record's
failure: a malformed registry entry or a row version this code does not read
is a statement about this verifier, not about the document.
"""

from __future__ import annotations

import argparse
import importlib
import re
import json
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import attest as attest_mod, derive, receipts as receipts_mod, witness as witness_mod
from .canonical import one_line, inside, NotAnInput, NotCanonicalisable, canonical_input, digest_file, digest_obj, same_value
from .record import is_safe_name, INPUTS_FILE, POLICY_FILE, UnknownFormatVersion, declared_format_version, record_defects
from .registry import RegistryUnreadable, load_registry, resolve
from .stream import link_check
from .rows import ROW_VERSION_KEYED, RowError, UnknownRowVersion, keyed_input_digest, load_rows, verify_chain
from .signing import SignatureCheckRaised, payload_hash, verify_signature
from .assurance import assess, render_text
from .canonical import read_jsonl, loads as strict_loads
from .canonical import read_argument, read_named
from .canonical import NotAFileOfItsOwn, OutsideTheRoot, ReaderDeclined
from . import cli
from .output import block, document, line, lines

ESTABLISHED, NOT_ESTABLISHED, FAILED, UNREADABLE = 0, 1, 2, 3

# The properties every verification of every record decides. A report that does
# not carry one of these has not judged it, and a property nobody judged is not
# a property that holds: the verdict treats an absent core property as unknown
# rather than letting it drop out of the set it is computed over. Without this
# the verdict is a statement about the checks that ran and is read as a
# statement about the checks there are. The conditional properties (replay,
# stream, receipts, witness, invocation, completeness) are absent legitimately
# and are not listed.
CORE_PROPERTIES = (
    "document", "signing_trust", "signature", "chain",
    "decisions", "profile", "correctness", "retained",
)
RECORD_FILE = "record.json"

# What a supplied file that cannot be read, or is valid JSON of the wrong shape,
# raises while a check reads it: I/O (OSError); decoding, parsing and canonical
# form (ValueError: JSONDecodeError, NotJSON, UnicodeDecodeError,
# NotCanonicalisable, RowError); a missing member or a value of the wrong kind
# (KeyError, TypeError, AttributeError, IndexError); an unreadable registry; and
# key material the signature library will not parse. A check that catches these
# reports the file's state. Anything else is the verifier's own fault: it
# reaches the command's guard and exits 3, never a property's state.
SUPPLIED_FILE_FAULTS = (OSError, ValueError, KeyError, TypeError, AttributeError, IndexError,
                        RecursionError, RegistryUnreadable, SignatureCheckRaised)
# RecursionError is a RuntimeError, so it was not in this tuple, and a supplied
# document nested deeply enough escaped the per-property handler and became
# "a fault in the verifier ... nothing was judged", exit 3. That reports the
# document's defect as ours and denies a verdict on the whole run, which is the
# same rule as 5 against 6 read backwards. Finding F4, 24 November 2026.


# Every property detail passes through Report.add, and some of them interpolate
# strings that a record, a receipt, a witness statement, an attestation or a
# prior record supplied. A newline in one of those ends the line and the next
# line reads as the verifier's own: three hostile-record passes found that in
# eight different fields -- a retained name, a ledger path, a decider id, a
# receipt ts, an attestation arrival, a prior payload_hash, and two more -- and
# each was escaped where it was found, which is how there came to be a next one.
#
# So it is escaped here instead, at the one place every detail reaches, rather
# than at each site that composes one. No honest detail in this tree contains a
# control character (measured: zero of the report.add calls under dr/ and tools/
# carry one), so this is a no-op on every real report and no published output
# moved. Escaping at the sites stays where it is: a name is still shown through
# _shown, because a caller should not have to rely on this.
def _one_line(detail: str) -> str:
    """A property detail is one line. A supplied document does not get to add one."""
    return one_line(detail)


class Report:
    def __init__(self) -> None:
        self.properties: List[Dict[str, Any]] = []
        self.notes: List[str] = []

    def add(self, name: str, state: str, detail: str) -> None:
        assert state in ("established", "unknown", "failed", "n/a"), state
        self.properties.append({"property": name, "state": state, "detail": _one_line(detail)})

    def state(self, name: str) -> Optional[str]:
        for p in self.properties:
            if p["property"] == name:
                return p["state"]
        return None

    def missing_core(self) -> List[str]:
        """Core properties this report never judged. Absence is not agreement."""
        present = {p["property"] for p in self.properties}
        return [n for n in CORE_PROPERTIES if n not in present]

    @property
    def verdict(self) -> int:
        states = {p["state"] for p in self.properties}
        if "failed" in states:
            return FAILED
        if "unknown" in states or self.missing_core():
            return NOT_ESTABLISHED
        return ESTABLISHED

    def all_properties(self) -> List[Dict[str, Any]]:
        """The properties as the report states them, the core ones never judged included as unknown."""
        return self.properties + [
            {"property": n, "state": "unknown", "detail": "not judged: this verification never decided it"}
            for n in self.missing_core()
        ]

    def to_text(self, directory: Path, assurance: bool = False) -> str:
        return "\n".join(self.to_lines(directory, assurance=assurance))

    def to_lines(self, directory: Path, assurance: bool = False) -> List[str]:
        """The report, one item per line. A caller that writes it hands this
        list to `dr.output.lines`, so that the lines are the report's and
        nothing inside one can add another."""
        label = {0: "ESTABLISHED", 1: "NOT ESTABLISHED", 2: "FAILED"}[self.verdict]
        width = max(len(p["property"]) for p in self.properties)
        mark = {"established": "OK     ", "unknown": "UNKNOWN", "failed": "FAILED ", "n/a": "n/a    "}
        lines = [str(directory), ""]
        for p in self.properties:
            lines.append(f"  {mark[p['state']]} {p['property']:<{width}}  {p['detail']}")
        for n in self.missing_core():
            lines.append(f"  {mark['unknown']} {n:<{width}}  not judged: this verification never decided it")
        for n in self.notes:
            lines.append(f"  note: {n}")
        lines += ["", f"VERDICT: {label}"]
        if self.verdict == NOT_ESTABLISHED:
            lines.append("Nothing failed. At least one property could not be established, and an unestablished property is not one that holds.")
        if assurance:  # after the table and the verdict, never in place of them (dr/assurance.py)
            lines += [""] + render_text(assess(self.all_properties()))
        return lines

    def to_json(self, directory: Path, assurance: bool = False) -> str:
        return json.dumps(self.to_document(directory, assurance=assurance), indent=2, sort_keys=True)

    def to_document(self, directory: Path, assurance: bool = False) -> Dict[str, Any]:
        out = {
            "run_directory": str(directory),
            "verdict": {0: "ESTABLISHED", 1: "NOT ESTABLISHED", 2: "FAILED"}[self.verdict],
            "exit_code": self.verdict,
            "properties": self.all_properties(),
            "notes": self.notes,
        }
        if assurance:  # beside the properties it is computed from, and carrying them (dr/assurance.py)
            out["assurance"] = assess(out["properties"])
        return out


def _shown(name: str) -> str:
    """A record-chosen name, safe to put in a line a reader reads as the tool's.

    ``record_defects`` already refuses a control character in a retained name, so
    a record carrying one fails at ``document`` and never reaches here. This is
    the second half of that: the renderer does not depend on validation for its
    own safety, because a name with an escape and a newline in it can forge a
    property line and a verdict in the verifier's own stdout (finding 3 of the
    hostile-record pass of 23 November 2026).

    The same predicate decides both, so there is one answer to "is this name
    safe", and an ordinary name is printed exactly as it always was.
    """
    return name if is_safe_name(name) else repr(name)


def _inside_run_directory(directory: Path, p: Path) -> bool:
    """A retained name must denote a file inside the run directory.

    The record chooses the name, so resolving it is the reader's exposure.
    ``Path.is_file()`` and ``digest_file`` both follow symlinks, so without this
    a record could name a link to any absolute path, have the reader confirm
    that file's digest, and be reported established over a file that is not the
    record's -- and a mismatch prints the external file's true digest, which is
    a content oracle for the reader's machine. Reproduced as finding 4 of the
    hostile-record pass of 23 November 2026.

    Both sides are resolved, because the run directory may itself be reached
    through a link, and a name is refused outright if it is a link: there is no
    legitimate reason for a record's own retained file to be one.
    """
    return inside(directory, p)


class VerifierFault(Exception):
    """A fault of this verifier, never a verdict about the record.

    Deliberately not a `ValueError` and not in `SUPPLIED_FILE_FAULTS`, so no
    per-property handler can catch it and report it as the document's defect.
    It reaches the command's guard and exits 3, which is what that code is for.
    """


def _not_judged(report: "Report", why: str) -> None:
    """Record the core properties a bail-out never reached, rather than omitting them."""
    for name in report.missing_core():
        report.add(name, "unknown", f"not judged: {why}")


def _load_json(path: Path, root) -> Any:
    """`root` is the directory the file must stay inside, or None when the path
    is one this reader was given. Positional and required for the same reason as
    `load_rows`."""
    if root is None:
        return strict_loads(read_argument(path).decode("utf-8"))
    return strict_loads(read_named(root, Path(path).name
                                   if Path(path).parent == Path(root)
                                   else Path(path)).decode("utf-8"))


def verify_directory(
    directory: Path,
    registry_path: Path,
    *,
    replay_module: Optional[str] = None,
    prior_record: Optional[Path] = None,
    receipt_paths: Optional[List[Path]] = None,
    witness_statement: Optional[Path] = None,
    witness_registry: Optional[Path] = None,
    decider_registry: Optional[Path] = None,
    conformance_evidence: Optional[List[Path]] = None,
) -> Report:
    report = Report()
    registry: Optional[Dict[str, Any]] = None
    directory = Path(directory)
    record_path = directory / RECORD_FILE
    try:
        record = _load_json(record_path, directory)
    except ReaderDeclined as exc:
        # The reader's own limit stopped the one file every property depends on.
        # That is not "the directory cannot be read at all", which is exit 3 and
        # a statement about the document: nothing here is wrong with the record.
        # Every property is unknown and the limit is named.
        _not_judged(report, f"this reader declined to read {RECORD_FILE}: {exc}")
        return report
    if not isinstance(record, dict):
        raise ValueError("record.json is not an object")

    # --- document ---------------------------------------------------------
    try:
        declared_format_version(record)
    except UnknownFormatVersion as exc:
        report.add("document", "unknown", str(exc))
        for name in (n for n in CORE_PROPERTIES if n != "document"):
            report.add(name, "unknown", "not judged: the record's format version is not one this verifier reads")
        return report
    except ValueError as exc:
        report.add("document", "failed", str(exc))
        _not_judged(report, "the record's document property failed, so nothing further was checked")
        return report
    defects = record_defects(record)
    if defects:
        report.add("document", "failed", "the record is not a v1 record: " + "; ".join(defects))
        _not_judged(report, "the record's document property failed, so nothing further was checked")
        return report
    if record["payload_hash"] != payload_hash(record):
        report.add("document", "failed", "payload_hash does not recompute from the record's own fields")
        return report
    report.add("document", "established", f"format_version {record['format_version']} shape, and payload_hash recomputes from the canonical payload")

    # --- signing trust and signature ---------------------------------------
    pem: Optional[str] = None
    try:
        registry = load_registry(registry_path)
        state, detail, pem = resolve(registry, record["signing_key_id"], record["payload_hash"])
        report.add("signing_trust", {"honoured": "established", "failed": "failed", "unknown": "unknown"}[state], detail)
    except RegistryUnreadable as exc:
        report.add("signing_trust", "unknown", f"the registry could not be read, so nothing about trust can be decided: {exc}")
    if pem is None:
        report.add("signature", "unknown", "no honoured key to verify with, so the signature was not checked")
    else:
        try:
            ok, detail = verify_signature(record, pem)
            report.add("signature", "established" if ok else "failed", detail)
        except SignatureCheckRaised as exc:
            report.add("signature", "unknown", f"the signature check could not be performed: {exc}")

    # --- chain -------------------------------------------------------------
    rows: Optional[List[Dict[str, Any]]] = None
    ledger_path = directory / record["ledger"]["path"]
    # The ledger is a record-chosen file reference exactly as a retained name is,
    # and the containment guard was applied to `retained` and not here, so a
    # ledger could be a link to a file outside the directory the reader was asked
    # to check and the run still reported ESTABLISHED. Finding D of the
    # hostile-record pass of 24 November 2026; the same helper, the second site.
    if ledger_path.is_symlink() or not _inside_run_directory(directory, ledger_path):
        report.add("chain", "failed", f"the record names ledger {_shown(record['ledger']['path'])} and it is not a file inside this directory")
    elif not ledger_path.is_file():
        # !r, not _shown: this message predates the escaping and its exact text is
        # held byte for byte by tests/test_assurance.py against the reports as they
        # were. _shown drops the quotes an ordinary name had.
        report.add("chain", "failed", f"the record names ledger {record['ledger']['path']!r} and it is not in this directory")
    else:
        try:
            loaded = load_rows(ledger_path, directory)
            terminal = verify_chain(loaded)
            if terminal != record["ledger"]["terminal_hash"]:
                report.add("chain", "failed", f"the chain re-derives to {terminal} and the record signs {record['ledger']['terminal_hash']}")
            elif len(loaded) != record["ledger"]["row_count"]:
                report.add("chain", "failed", f"the ledger has {len(loaded)} rows and the record signs {record['ledger']['row_count']}")
            else:
                rows = loaded
                report.add("chain", "established", f"{len(rows)} rows re-derive from GENESIS to the signed terminal hash")
        except ReaderDeclined as exc:
            report.add("chain", "unknown", f"this reader declined to read the ledger: {exc}")
        except UnknownRowVersion as exc:
            report.add("chain", "unknown", str(exc))
        except RowError as exc:
            report.add("chain", "failed", str(exc))

    if rows is None:
        # The chain's own state already decides the verdict. Everything computed
        # from rows is unknown, not failed: it was never computed.
        why = "not computed: the rows were not established"
        for name in ("decisions", "profile", "correctness", "retained", "replay", "invocation", "stream", "completeness", "receipts", "witness"):
            report.add(name, "unknown", why)
        return report

    # --- decisions ---------------------------------------------------------
    derived = derive.derive_all(rows)
    problems: List[str] = []
    if derived["counts"] != record["counts"]:
        problems.append(f"counts: record {record['counts']} rows {derived['counts']}")
    if derived["policy_digests"] != record["policy_digests"]:
        problems.append(f"policy_digests: record {record['policy_digests']} rows {derived['policy_digests']}")
    expected_decider = f"{record['decider']['id']}@{record['decider']['version']}"
    if derived["deciders"] != [expected_decider]:
        problems.append(f"decider: record {expected_decider!r} rows {derived['deciders']}")
    undeclared = sorted(set(derived["counts"]["by_outcome"]) - set(record["decider"]["outcomes"]))
    if undeclared:
        problems.append(f"outcomes not in the decider's declared vocabulary: {undeclared}")
    if problems:
        report.add("decisions", "failed", "; ".join(problems))
    else:
        report.add("decisions", "established", f"{derived['counts']['decisions']} rows written, by outcome {derived['counts']['by_outcome']}, one decider, {len(derived['policy_digests'])} policy; a count of what the producer wrote, not of what happened")

    # --- profile -----------------------------------------------------------
    supported = derived["supported_profile"]
    if supported is None:
        report.add("profile", "failed", f"{derive.labelled_count(rows)} of {len(rows)} rows are labelled; a ledger supports a profile only when all or none are")
    elif supported != record["profile"]:
        report.add("profile", "failed", f"the record declares {record['profile']!r} and the rows support {supported!r}")
    else:
        report.add("profile", "established", f"the rows support the declared profile {supported!r}")

    # --- correctness -------------------------------------------------------
    if record["profile"] == derive.PROFILE_BENCHMARK and supported == derive.PROFILE_BENCHMARK:
        if derived.get("benchmark") == record.get("benchmark"):
            b = derived["benchmark"]
            report.add("correctness", "established", f"{b['agree']} of {b['labelled']} decisions agree with their labels; recomputed from the rows")
        else:
            report.add("correctness", "failed", f"record {record.get('benchmark')} rows {derived.get('benchmark')}")
    elif record["profile"] == derive.PROFILE_BENCHMARK:
        report.add("correctness", "failed", "the record claims correctness figures over rows that do not all carry labels")
    elif supported == derive.PROFILE_BENCHMARK:
        # The content supports a correctness property and the record declined
        # to carry it. A declared profile is never a licence to skip a check
        # the rows allow, so this is a failure of the record, not an absence.
        report.add("correctness", "failed", "every row carries a label, so correctness is computable, and the record declares a profile that omits it")
    else:
        report.add("correctness", "n/a", "the production profile carries no correctness property: the rows have no labels and the record claims none")

    # --- retained files ----------------------------------------------------
    retained = record["retained"]
    if not retained:
        report.add("retained", "n/a", "no retained files are named by the record")
    else:
        issues: List[str] = []
        absent: List[str] = []
        # A file this reader declined to read whole is neither a defect in the
        # record nor a file that is missing: nothing was checked about it. It was
        # a ValueError until this, so the handler below reported a lowered
        # DR_MAX_LEDGER_BYTES as the record failing a check it was never given,
        # and after the class moved it escaped to the command's guard and exited
        # 3 instead. Unknown, naming the limit.
        declined: List[str] = []
        for name, digest in retained.items():
            p = directory / name
            if p.is_symlink() or not _inside_run_directory(directory, p):
                # Not unknown and not absent: the record named something that is
                # not a file of its own, which is a statement about the record.
                issues.append(f"{_shown(name)}: not a file inside the run directory")
                continue
            if not p.is_file():
                # The record names it and this copy lacks it. The digest check
                # could not run, so this is unknown, not failed: a producer may
                # hand the same signed record to a reader without the file
                # (selective disclosure), and the reader must see that
                # custody of that file is not established, not that the
                # record lied. A file that is present and differs is a failure.
                absent.append(name)
                continue
            try:
                actual = digest_file(p, root=directory)
            except ReaderDeclined as exc:
                declined.append(f"{_shown(name)}: {exc}")
                continue
            if actual != digest:
                issues.append(f"{_shown(name)}: digest {actual} differs from the recorded {digest}")
        # Reading a file is in the catch; hashing what was read is not. The
        # file's shape raises inside the read, and a parsed JSON value that
        # has no canonical form raises NotCanonicalisable, named below. Any
        # other exception from the hash is the verifier's own, and reaches the
        # command's guard rather than this property's state.
        if POLICY_FILE in retained and POLICY_FILE not in absent and not any(i.startswith(POLICY_FILE) for i in issues):
            try:
                pol = _load_json(directory / POLICY_FILE, directory)
            except ReaderDeclined as exc:
                declined.append(f"{POLICY_FILE}: {exc}")
            except SUPPLIED_FILE_FAULTS as exc:
                issues.append(f"{POLICY_FILE}: not readable as JSON: {exc}")
            else:
                try:
                    pol_digest = digest_obj(pol)
                except NotCanonicalisable as exc:
                    issues.append(f"{POLICY_FILE}: has no canonical form: {exc}")
                else:
                    # The digests the rows carry, and not the record's list of
                    # them: `decisions` compares the two, and a list that says
                    # one where the rows carry two was taken here as one.
                    carried = derive.policy_digests(rows)
                    if len(carried) == 1 and pol_digest != carried[0]:
                        issues.append(f"{POLICY_FILE}: its canonical digest is not the policy digest the rows carry")
        if INPUTS_FILE in retained and INPUTS_FILE not in absent and not any(i.startswith(INPUTS_FILE) for i in issues):
            try:
                lines, salt = _read_inputs(directory, rows)
            except ReaderDeclined as exc:
                declined.append(f"{INPUTS_FILE}: {exc}")
            except SUPPLIED_FILE_FAULTS as exc:
                issues.append(f"{INPUTS_FILE}: not readable: {exc}")
            else:
                if len(lines) != len(rows):
                    issues.append(f"{INPUTS_FILE}: {len(lines)} inputs for {len(rows)} rows")
                else:
                    for row, item in zip(rows, lines):
                        if not isinstance(item, dict) or item.get("seq") != row["seq"]:
                            issues.append(f"{INPUTS_FILE}: entry for seq {row['seq']} does not hash to the row's input_digest")
                            break
                        try:
                            expected = keyed_input_digest(salt, item.get("input")) if salt is not None else digest_obj(item.get("input"))
                        except NotCanonicalisable as exc:
                            issues.append(f"{INPUTS_FILE}: entry for seq {row['seq']} has no canonical form: {exc}")
                            break
                        if expected != row["input_digest"]:
                            issues.append(f"{INPUTS_FILE}: entry for seq {row['seq']} does not hash to the row's input_digest")
                            break
        if issues:
            report.add("retained", "failed", "; ".join(issues)
                       + (f"; not present in this copy: {absent}" if absent else "")
                       + (f"; not read: {'; '.join(declined)}" if declined else ""))
        elif declined:
            report.add("retained", "unknown", "this reader declined to read: " + "; ".join(declined)
                       + (f"; also not present in this copy: {absent}" if absent else ""))
        elif absent:
            report.add("retained", "unknown", f"named by the record and not present in this copy, so their digests could not be checked: {absent}; the other {len(retained) - len(absent)} retained file(s) match")
        else:
            report.add("retained", "established", f"{len(retained)} retained file(s) present with their digests" + (", inputs match the rows" if INPUTS_FILE in retained else "") + (_policy_and_the_rows(rows) if POLICY_FILE in retained else ""))
    unnamed = sorted(p.name for p in directory.iterdir() if p.is_file() and p.name not in retained and p.name not in (RECORD_FILE, record["ledger"]["path"]))
    if unnamed:
        report.notes.append(f"files in the directory the record does not name, and says nothing about: {unnamed}")

    # --- replay ------------------------------------------------------------
    if replay_module:
        _replay(report, directory, record, rows, replay_module, conformance_evidence or [])
    else:
        report.add("replay", "n/a", "not requested; pass --replay <decider module> to re-decide the retained inputs")

    # --- invocation ----------------------------------------------------------
    _invocation(report, directory, record, rows, registry, decider_registry)

    # --- stream ------------------------------------------------------------
    stream = record.get("stream")
    if stream is None:
        report.add("stream", "n/a", "the record is not part of a stream")
    elif stream["seq"] == 1:
        report.add("stream", "established", f"first record of stream {stream['stream_id']!r}; nothing prior to link to")
    elif prior_record is None:
        report.add("stream", "unknown", f"the record claims to follow seq {stream['seq'] - 1} of stream {stream['stream_id']!r} (prev_record_hash {stream['prev_record_hash'][:23]}...); pass --prior to check the link")
    else:
        # Three outcomes kept apart: the prior could not be read (about the file
        # supplied), the check could not run (about the verifier), and the link
        # does not hold (about the record). Only the last is the record's failure.
        state, reasons = "unknown", []
        try:
            prior = _load_json(prior_record, None)   # a path this reader was given
        except ReaderDeclined as exc:
            reasons = [f"this reader declined to read the prior record supplied: {exc}"]
        except (OSError, ValueError, RecursionError) as exc:  # NotJSON is a ValueError
            reasons = [f"the prior record supplied could not be read: {exc}"]
        else:
            try:
                state, reasons = link_check(record, prior)
            except SUPPLIED_FILE_FAULTS as exc:  # the prior's or the record's shape; anything else is the verifier's and propagates
                state, reasons = "unknown", [f"the prior supplied could not be checked against: {type(exc).__name__}: {exc}"]
        # Established is the named case in both dispatches below, and anything
        # else fails closed. They read `else` as established until 24 November
        # 2026, so a state added to a helper later -- a containment guard that
        # returned None -- was a pass, and a FAILED record verified at exit 0.
        # A property's state is never a default.
        # Each of the three states is named, and anything else is a fault of
        # this verifier rather than a verdict about the record.
        #
        # They read `else` as established until 24 November 2026, so a state
        # added to a helper later -- a containment guard that returned None --
        # was a pass and a FAILED record verified at exit 0. The fix made the
        # unnamed case `failed`, which is the same mistake pointed the other
        # way: a helper of ours returning something we did not plan for is not
        # the record's doing, and reporting it as the record's defect is the
        # defect class that reads as dishonesty. It raises now, and the
        # command's guard turns it into exit 3.
        if state == "failed":
            report.add("stream", "failed", "; ".join(reasons))
        elif state == "unknown":
            report.add("stream", "unknown", "; ".join(reasons))
        elif state != "established":
            raise VerifierFault(
                f"link_check returned {state!r}, which is not one of established, "
                f"unknown or failed; nothing about the record is being reported")
        else:
            note = ("; " + "; ".join(reasons)) if reasons else ""
            state, detail = _prior_row_references(rows, prior, Path(prior_record))
            if state == "established":
                report.add("stream", "established", f"follows seq {stream['seq'] - 1} of stream {stream['stream_id']!r}: prev_record_hash, seq and decision numbering all continue from the prior{detail}{note}; nothing here says whether a record after seq {stream['seq']} exists")
            elif state == "unknown":
                report.add("stream", "unknown", detail)
            elif state == "failed":
                report.add("stream", "failed", detail)
            else:
                raise VerifierFault(
                    f"_prior_row_references returned {state!r}, which is not one of "
                    f"established, unknown or failed; nothing about the record is "
                    f"being reported")

    # --- completeness and receipts ------------------------------------------
    _completeness(report, record, rows, registry, receipt_paths or [])

    # --- witness -----------------------------------------------------------
    if witness_statement is None:
        report.add("witness", "n/a", "no witness statement supplied; a record witnesses nothing about itself")
    else:
        try:
            statement = _load_json(witness_statement, None)   # given to this reader
            wreg = load_registry(witness_registry) if witness_registry else None
            if wreg is None:
                report.add("witness", "unknown", "a witness statement was supplied without --witness-registry, so the witness key cannot be resolved")
            elif registry is None:
                report.add("witness", "unknown", "the producer registry could not be read, so a witness key cannot be told apart from a producer key")
            else:
                state, detail = witness_mod.check(statement, record, wreg, registry)
                report.add("witness", state, detail)
        except RegistryUnreadable as exc:
            report.add("witness", "unknown", f"the witness registry could not be read: {exc}")
        except ReaderDeclined as exc:
            report.add("witness", "unknown", f"this reader declined to read a file it needed: {exc}")
        except SUPPLIED_FILE_FAULTS as exc:
            report.add("witness", "unknown", f"the witness statement could not be read: {exc}")
    return report


def _prior_row_references(rows, prior, prior_path: Path):
    """Rows of a stream record may name rows of the prior record by hash (`ext.prior_row`, SPEC §12).

    Returns (state, detail). Established with an empty detail when no row
    names one; established with a clause when every named hash is a row of
    the prior's ledger and that ledger re-derives to what the prior signs;
    unknown when rows name prior rows and the prior's ledger is not beside
    its record; failed when a named hash is not a row of the prior, or the
    prior's ledger does not re-derive to the prior's signed terminal hash.
    """
    if not rows:
        return "established", ""
    named = [(r["seq"], r["ext"]["prior_row"]) for r in rows if isinstance(r.get("ext"), dict) and "prior_row" in r["ext"]]
    if not named:
        return "established", ""
    bad_shape = [seq for seq, h in named if not isinstance(h, str)]
    if bad_shape:
        return "failed", f"rows {bad_shape} carry ext.prior_row that is not a string"
    ledger_path = prior_path.parent / prior["ledger"]["path"]
    if ledger_path.is_symlink() or not _inside_run_directory(prior_path.parent, ledger_path):
        # "failed", not None: this function's states are established, unknown and
        # failed, and a None fell through the caller's else, which read as
        # established -- a FAILED record verified at exit 0. Consistent with the
        # record's own ledger, where containment failure is `chain` failed: the
        # path was checked and it is wrong, which is the prior's defect and not
        # an inability to check.
        return "failed", f"the prior record names ledger {_shown(prior['ledger']['path'])} and it is not a file beside it"
    if not ledger_path.exists():
        return "unknown", f"{len(named)} row(s) name rows of the prior by hash; the prior's ledger ({prior['ledger']['path']}) is not beside its record, so they cannot be checked"
    try:
        prior_rows = load_rows(ledger_path, prior_path.parent)
        terminal = verify_chain(prior_rows)
    except ReaderDeclined as exc:
        return "unknown", f"{len(named)} row(s) name rows of the prior by hash, and this reader declined to read the prior's ledger: {exc}"
    except (RowError, UnknownRowVersion) as exc:
        return "failed", f"{len(named)} row(s) name rows of the prior by hash, and the prior's ledger does not re-derive: {exc}"
    except (NotAFileOfItsOwn, OutsideTheRoot) as exc:
        # A directory or a pipe where the prior's ledger should be exists, so
        # the check above lets it through and the read refuses it. Neither is a
        # RowError, so it left this function as a ValueError and the command
        # said the run directory could not be read, at exit 3, about a
        # directory it had read. The same state as the guard above gives a
        # ledger that is not a file beside its record.
        return "failed", f"the prior's ledger, {_shown(prior['ledger']['path'])}, is not a file beside its record: {exc}"
    if terminal != prior["ledger"]["terminal_hash"] or len(prior_rows) != prior["ledger"]["row_count"]:
        return "failed", f"{len(named)} row(s) name rows of the prior by hash, and the prior's ledger re-derives to a terminal hash the prior does not sign"
    present = {r["row_hash"] for r in prior_rows}
    missing = [seq for seq, h in named if h not in present]
    if missing:
        return "failed", f"rows {missing} name rows the prior's ledger does not have"
    return "established", f"; {len(named)} row(s) name rows of the prior by hash, every one a row the prior signs"


def _completeness(report: Report, record: Dict[str, Any], rows: List[Dict[str, Any]], registry: Optional[Dict[str, Any]], receipt_paths: List[Path]) -> None:
    """Completeness is never established. It is n/a (not claimed) or failed (refuted)."""
    not_claimed = (
        f"not claimed and not establishable: the {len(rows)} rows are what the producer wrote, and nothing in a "
        "self-signed record bounds what it did not write. A receipt (--receipt) for a decision the record lacks refutes it"
    )
    if not receipt_paths:
        report.add("completeness", "n/a", not_claimed)
        report.add("receipts", "n/a", "no receipts supplied")
        return
    if registry is None:
        report.add("completeness", "n/a", not_claimed)
        report.add("receipts", "unknown", "receipts were supplied and the registry could not be read, so their signatures cannot be checked")
        return
    outcomes: Dict[str, List[str]] = {}
    for path in receipt_paths:
        try:
            receipt = _load_json(path, None)   # under the receipts directory this reader named
            state, detail = receipts_mod.check(receipt, record, rows, registry)
        except ReaderDeclined as exc:
            state, detail = "unknown", f"this reader declined to read it: {exc}"
        except SUPPLIED_FILE_FAULTS as exc:
            state, detail = "unknown", f"{path}: could not be read: {exc}"
        outcomes.setdefault(state, []).append(f"{Path(path).name}: {detail}")
    missing = outcomes.get("missing", [])
    altered = outcomes.get("altered", [])
    invalid = outcomes.get("invalid", [])
    unknown = outcomes.get("unknown", [])
    included = outcomes.get("included", [])
    foreign = outcomes.get("foreign", [])
    if missing:
        highest = max(int(m.split("decision seq ")[1].split(" ")[0]) for m in missing)
        report.add("completeness", "failed", f"refuted: the producer signed a receipt for decision seq {highest} of this run and the record has {len(rows)} rows, so at least {highest - len(rows)} acknowledged decision(s) are not in it")
    else:
        report.add("completeness", "n/a", not_claimed + f"; {len(receipt_paths)} receipt(s) checked, {len(included)} matched a row, none pointed past the ledger")
    if missing or altered or invalid:
        report.add("receipts", "failed", "; ".join(missing + altered + invalid))
    elif unknown:
        report.add("receipts", "unknown", "; ".join(unknown))
    elif included:
        report.add("receipts", "established", f"{len(included)} receipt(s) name decisions that are in the record unchanged" + (f"; {len(foreign)} receipt(s) were for other runs and were ignored" if foreign else ""))
    else:
        report.add("receipts", "unknown", f"{len(foreign)} receipt(s) supplied and none was for this run")


def _invocation(report: Report, directory: Path, record: Dict[str, Any], rows: List[Dict[str, Any]], registry: Optional[Dict[str, Any]], decider_registry: Optional[Path]) -> None:
    """Did the named decider decide these rows? Established only by the decider's own signatures (dr.attest)."""
    if attest_mod.ATTESTATIONS_FILE not in record["retained"]:
        report.add("invocation", "n/a", "not claimed: no decider attestations are retained, so the rows are the producer's word on what the decider said; replay checks the words, not that the decider was called")
        return
    if report.state("retained") != "established":
        report.add("invocation", "unknown", f"attestations are retained and retained is {report.state('retained')} in this copy, so they cannot be read as what was signed")
        return
    if decider_registry is None:
        report.add("invocation", "unknown", "attestations are retained and no --decider-registry was given, so the decider's key cannot be resolved")
        return
    try:
        dreg = load_registry(decider_registry)
        attestations = attest_mod.load(directory / attest_mod.ATTESTATIONS_FILE, directory)
    except ReaderDeclined as exc:
        # The return was missing, so the next statement read a name this branch
        # had not bound: an UnboundLocalError, which the command's guard printed
        # as a fault in the verifier at exit 3.
        report.add("invocation", "unknown", f"this reader declined to read a file it needed: {exc}")
        return
    except SUPPLIED_FILE_FAULTS as exc:
        report.add("invocation", "unknown", f"the attestations or the decider registry could not be read: {exc}")
        return
    state, detail = attest_mod.check(attestations, record, rows, dreg, registry)
    report.add("invocation", state, detail)


def _read_inputs(directory: Path, rows: List[Dict[str, Any]]):
    """The retained inputs and, for keyed (v2) rows, the salt from the file's first line.

    A v2 ledger's inputs file must start with {"salt": hex}; a v1 ledger's must
    not. Either mismatch is reported as an unreadable inputs file.
    """
    lines = [strict_loads(l) for _, l in read_jsonl(directory / INPUTS_FILE, root=directory)]
    keyed = bool(rows) and rows[0].get("v") == ROW_VERSION_KEYED
    salt = None
    if keyed:
        if not lines or set(lines[0]) != {"salt"}:
            raise ValueError("v2 rows need a salt line first in inputs.jsonl")
        salt = bytes.fromhex(lines[0]["salt"])
        lines = lines[1:]
    elif lines and set(lines[0]) == {"salt"}:
        raise ValueError("a salt line is present but the rows are not keyed (v1)")
    return lines, salt


def _established_version(record: Dict[str, Any], ident: str, evidence_paths: List[Path]) -> Tuple[str, str]:
    """Is `ident` a version the record names as established by a conformance run?

    Returns (state, what to say), where state is one of "accepted", "refused",
    "unknown" or "not_named". It returned a bool, and growing it to four states
    is the shape that produced a wrong verdict once in this file: every caller
    names each state, and anything else raises.

    The naming is the producer's claim, like the record's own version. With
    the run's result supplied (--conformance-evidence), its digest must be the
    one the record names and it must report agreement on every request it did
    not exclude: a result may carry `excluded`, a list of named cases with a
    stated reason each (a corpus case the engine's invocation path cannot
    reproduce, for instance), and the exclusions are inside the digested
    result, so the name commits to them and the detail prints them. A result
    that does not support the name refuses the replay.
    """
    dec = record["decider"]
    for e in dec.get("established_versions") or []:
        if f"{dec['id']}@{e['version']}" != ident:
            continue
        # A supplied file this verifier cannot use leaves replay unknown, which
        # is the rule --receipt and --decider-registry already follow. It used to
        # `continue` past an unreadable file, a file that is not a result, and a
        # result carrying another digest, and then fall through to "not
        # supplied; the producer's claim". So one mistyped path moved a record
        # from NOT ESTABLISHED at exit 1 to ESTABLISHED at exit 0, and the only
        # sign was a line saying the evidence was not supplied when a file had
        # been. "Not supplied" is printed only when no file was given.
        unusable: List[str] = []
        wrong_digest = 0
        for path in evidence_paths:
            try:
                # The caller named this path, so a link to it is the reader's
                # own business; the regular-file check and the bound still
                # apply, and a FIFO here hung the verifier indefinitely.
                run = strict_loads(read_argument(path).decode("utf-8"))
                body = run.get("full_corpus", run)
                got = digest_obj(body)
            except ReaderDeclined as exc:
                unusable.append(f"{path.name}: {exc}")
                continue
            except SUPPLIED_FILE_FAULTS as exc:
                # NotAFileOfItsOwn and the rest are ValueErrors, which the old
                # `except (OSError, ValueError, TypeError)` swallowed into a
                # `continue`; naming the file is the whole point here.
                unusable.append(f"{path.name}: not a conformance result this verifier can read: {type(exc).__name__}: {exc}")
                continue
            if got != e["evidence"]:
                wrong_digest += 1
                continue
            agree, total = body.get("agree_decision_reason_and_error_presence"), body.get("requests")
            excluded = body.get("excluded") or []
            well_formed = isinstance(excluded, list) and all(isinstance(x, dict) and isinstance(x.get("reason"), str) and x["reason"] for x in excluded)
            if isinstance(agree, int) and isinstance(total, int) and total > 0 and well_formed and agree == total - len(excluded) and body.get("engine") == e["version"]:
                exc = f", {len(excluded)} excluded and named: " + "; ".join(sorted({x['reason'] for x in excluded})) if excluded else ""
                return "accepted", f"under {ident}, which the record names as established by a conformance run ({agree} of {total}{exc}; {path.name}, digest matches)"
            return "refused", f"{ident} is named as established by {e['evidence']}, and that result reports {agree} of {total} with {len(excluded) if well_formed else 'malformed'} excluded for engine {body.get('engine')!r}; the name is not supported"
        if unusable:
            return "unknown", (f"{ident} is named as established by {e['evidence'][:19]}… and the "
                               f"evidence supplied could not be used: " + "; ".join(unusable))
        if wrong_digest:
            return "unknown", (f"{ident} is named as established by {e['evidence'][:19]}… and "
                               f"{wrong_digest} supplied result(s) carry another digest, so none of "
                               "them is the result the record names")
        return "accepted", f"under {ident}, which the record names as established by a conformance run (evidence {e['evidence'][:19]}…, not supplied; the producer's claim)"
    return "not_named", ""


def _policy_and_the_rows(rows: List[Dict[str, Any]]) -> str:
    """What `retained` says of policy.json. It is compared with the rows when
    they carry one policy digest (SPEC 8), and until 30 November 2026 the line
    said "policy matches the rows" whether or not it had been."""
    n = len(derive.policy_digests(rows))
    if n == 1:
        return ", policy matches the rows"
    return f", policy not compared with the rows, which carry {n} policy digests"


def _replay(report: Report, directory: Path, record: Dict[str, Any], rows: List[Dict[str, Any]], module_name: str, evidence_paths: List[Path]) -> None:
    if INPUTS_FILE not in record["retained"] or POLICY_FILE not in record["retained"]:
        report.add("replay", "unknown", f"replay needs {INPUTS_FILE} and {POLICY_FILE} retained; this record does not name them")
        return
    if report.state("retained") != "established":
        report.add("replay", "unknown", f"replay needs {INPUTS_FILE} and {POLICY_FILE} established, and retained is {report.state('retained')} in this copy")
        return
    try:
        mod = importlib.import_module(module_name)
        ident = f"{mod.DECIDER_ID}@{mod.DECIDER_VERSION}"
    except Exception as exc:
        report.add("replay", "unknown", f"the decider module could not be loaded: {exc}")
        return
    expected = f"{record['decider']['id']}@{record['decider']['version']}"
    how = ""
    if ident != expected:
        state, how = _established_version(record, ident, evidence_paths)
        if state == "unknown":
            report.add("replay", "unknown", how)
            return
        if state not in ("accepted", "refused", "not_named"):
            raise VerifierFault(
                f"_established_version returned {state!r}, which is not one of "
                "accepted, refused, unknown or not_named")
        if state != "accepted":
            # `expected` is built from the record's own decider.id, which
            # record_defects constrains only to a non-empty string. The
            # `decisions` detail a few lines above prints the same value through
            # !r; this one interpolated it raw. Finding B, 24 November 2026.
            report.add("replay", "unknown", how or f"the supplied decider is {ident}, the record names {_shown(expected)}; replaying with a different procedure proves nothing")
            return
        how = "; " + how
    # One policy is retained and replay constructs one decider from it. Rows
    # that carry another policy digest were decided under a policy this reader
    # does not have, and `retained` compares the file with the rows only when
    # they carry one digest. Review of 30 November 2026: a record whose rows
    # carry two digests, half of them a policy nobody retained, read "replay
    # ... reproduced every outcome and reason" and ESTABLISHED, here and on the
    # public tree. Re-deciding a row under a policy it does not name shows
    # nothing about that row, so nothing is replayed.
    # Replay reads the decider and its version from the record, which
    # `decisions` holds to the rows. Where that failed, what the record says of
    # its rows is not what the rows say, and a replay that went by it read
    # established beside the failure.
    if report.state("decisions") == "failed":
        report.add("replay", "unknown", "replay goes by what the record says of its rows, and decisions failed: the record's account of its rows is not theirs; nothing was replayed")
        return
    # Counted from the rows. The record's own list is the producer's summary,
    # and a record that lists one digest over rows that carry two was replayed.
    carried = derive.policy_digests(rows)
    if len(carried) > 1:
        report.add("replay", "unknown", f"the rows carry {len(carried)} policy digests and the record retains one "
                   f"{POLICY_FILE}; rows decided under another policy cannot be re-decided from it, so nothing was replayed")
        return
    # Both files were read once for `retained`, which is established or this
    # line is not reached. This is a second read, so it can be declined or find
    # the file changed, and neither was caught: the first reached the command's
    # guard as a fault in the verifier.
    try:
        policy = _load_json(directory / POLICY_FILE, directory)
        inputs = [item["input"] for item in _read_inputs(directory, rows)[0]]
    except ReaderDeclined as exc:
        report.add("replay", "unknown", f"this reader declined to read a file replay needs: {exc}")
        return
    except SUPPLIED_FILE_FAULTS as exc:
        report.add("replay", "unknown", f"{INPUTS_FILE} or {POLICY_FILE} could not be read a second time, so nothing was replayed: {type(exc).__name__}: {exc}")
        return
    try:
        decider = mod.Decider(policy)
        for row, item in zip(rows, inputs):
            # Replay decides the value the row's digest covers, not the retained
            # bytes' own reading of it: two inputs with one digest are one input
            # (SPEC §2), so a retained 396.0 is re-decided as 396.
            try:
                value = canonical_input(item)
            except NotAnInput as exc:
                report.add("replay", "failed", f"seq {row['seq']}: the retained input has no canonical value, so no gate decides it: {exc}")
                return
            outcome, reason, _ext = decider.decide(value)
            if (outcome, reason) != (row["outcome"], row["reason"]):
                form = "" if same_value(value, item) else "; the retained input is not in canonical form, and replay decided the value its digest covers"
                report.add("replay", "failed", f"seq {row['seq']}: replay gives ({outcome!r}, {reason!r}), the row records ({row['outcome']!r}, {row['reason']!r}){form}")
                return
    except Exception as exc:
        report.add("replay", "unknown", f"the decider raised while replaying, so replay could not be completed: {exc}")
        return
    report.add("replay", "established", f"re-deciding all {len(rows)} retained inputs with {ident} reproduced every outcome and reason{how}")


def main(argv: Optional[List[str]] = None) -> int:
    """The whole command, rendering and output included, under one guard: a
    fault in the verifier anywhere exits 3, never a verdict's code."""
    try:
        return _main(argv)
    except Exception as exc:  # noqa: BLE001 — a fault in the verifier must not exit with a verdict's code
        line(f'VERIFIER ERROR: {type(exc).__name__}: {exc} -- a fault in the verifier, not a verdict about the record; nothing was judged', to=sys.stderr)
        return UNREADABLE


#: One definition, in dr/cli.py, shared with the three tools that exited 2 on a
#: usage error. UNREADABLE and cli.USAGE_ERROR are the same number and a test
#: holds them together.
_Parser = cli.Parser


def _main(argv: Optional[List[str]] = None) -> int:
    ap = _Parser(description="Verify a decision record directory.")
    ap.add_argument("run_directory")
    ap.add_argument("--registry", required=True, help="key registry JSON")
    ap.add_argument("--replay", default=None, help="importable decider module to re-decide retained inputs")
    ap.add_argument("--prior", default=None, help="the previous record.json in this record's stream")
    ap.add_argument("--receipt", action="append", default=[], help="a decision receipt to check against the record; repeatable")
    ap.add_argument("--witness", default=None, help="a witness statement over this record")
    ap.add_argument("--witness-registry", default=None, help="key registry of witnesses")
    ap.add_argument("--decider-registry", default=None, help="key registry of the decider, for the invocation property (decider attestations, SPEC §15)")
    ap.add_argument("--conformance-evidence", action="append", default=[], help="a conformance run's result JSON, to check a decider version the record names as established (SPEC §8); repeatable")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--assurance", action="store_true", help="also state the assurance level the properties reach (A0-A4), after the table (SPEC §9.1)")
    args = ap.parse_args(argv)
    directory = Path(args.run_directory)
    if not directory.is_dir() or not (directory / RECORD_FILE).is_file():
        line(f'ERROR: {directory} is not a run directory with a {RECORD_FILE}', to=sys.stderr)
        return UNREADABLE
    try:
        report = verify_directory(
            directory,
            Path(args.registry),
            replay_module=args.replay,
            prior_record=Path(args.prior) if args.prior else None,
            receipt_paths=[Path(p) for p in args.receipt],
            witness_statement=Path(args.witness) if args.witness else None,
            witness_registry=Path(args.witness_registry) if args.witness_registry else None,
            decider_registry=Path(args.decider_registry) if args.decider_registry else None,
            conformance_evidence=[Path(p) for p in args.conformance_evidence],
        )
    except RecursionError:
        # A record nested past what this reader parses is a record that could
        # not be read. It reached the guard above and was printed as "a fault in
        # the verifier", which it is not: the code was right and the label was
        # the verifier blaming itself for the document.
        line(f'ERROR: could not read the run directory: {RECORD_FILE} is nested more deeply than this reader parses', to=sys.stderr)
        return UNREADABLE
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        line(f'ERROR: could not read the run directory: {exc}', to=sys.stderr)
        return UNREADABLE
    if args.json:
        document(report.to_document(directory, assurance=args.assurance), indent=2, sort_keys=True)
    else:
        lines(report.to_lines(directory, assurance=args.assurance))
    return report.verdict


if __name__ == "__main__":
    raise SystemExit(main())
