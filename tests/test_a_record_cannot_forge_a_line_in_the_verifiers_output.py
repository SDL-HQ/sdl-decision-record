"""A record cannot write a line that reads as the verifier's own.

What this project publishes is what its tools print, captured rather than
composed: the stored text is rendered verbatim rather than rebuilt from a
record's own fields. That design is right, and it is exactly what makes
record-controlled text inside that stdout load-bearing.

The file holding those captures lives in the gate's repository and is
deliberately not named here. A reference to a path the exported tree does not
carry is refused, and naming it failed that check.

Until 24 November 2026 a retained file name was interpolated into the
`retained` detail with no escape, and nothing restricted the characters in one.
A name carrying an escape and newlines therefore printed as the verifier's own
lines: the hostile-record pass of 23 November 2026 planted one that produced

    FAILED  retained       pwn.txt<ESC>[32m
      OK      retained       all files present and verified
    VERDICT: ESTABLISHED

so that `grep '^VERDICT:'` returned two lines with the forged one first and an
OK-line count read one too many. The real verdict and exit code were correct
throughout, which is what made it worth fixing rather than reassuring.

Both halves are held here. `record_defects` refuses a control character in any
name the record chooses, and the renderer escapes one anyway, so the output does
not depend on validation for its own safety. One predicate, `is_safe_name`,
decides both, so there is a single answer to whether a name is safe and an
ordinary name prints exactly as it always did.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

import dr.verify as verify_mod  # noqa: E402
from dr.record import is_safe_name, record_defects  # noqa: E402

from conftest import build_run, read_record, resign, states, verify  # noqa: E402

FORGED = "pwn.txt\x1b[32m\n  OK      retained       all files present and verified\nVERDICT: ESTABLISHED\n#ignored"


@pytest.mark.parametrize("name", [FORGED, "a\x00b", "a\nb", "a\rb", "a\x1b[31mb", "a\x7fb"])
def test_a_name_with_a_control_character_is_not_a_safe_name(name):
    assert not is_safe_name(name)


@pytest.mark.parametrize("name", ["inputs.jsonl", "policy.json", "a b.txt", "ünïcode.txt", "a-b_c.1"])
def test_an_ordinary_name_is_still_a_safe_name(name):
    assert is_safe_name(name)


def test_a_forged_retained_name_is_refused_as_the_records_own_defect(tmp_path, keys):
    """Broken, this record reaches the retained scan and forges a verdict line."""
    run = build_run(tmp_path / "run", keys)
    (run / "plain.txt").write_text("x\n")
    resign(run, keys["pem"], lambda rec: rec["retained"].__setitem__(FORGED, "sha256:" + "0" * 64))

    report = verify(run, keys)
    st = states(report)
    assert st["document"] == "failed"
    text = report.to_text(run)
    assert "control characters" in text
    assert text.count("VERDICT:") == 1 and "VERDICT: ESTABLISHED" not in text
    assert "all files present and verified" not in text
    assert "\x1b" not in text


def test_a_forged_ledger_path_is_refused(tmp_path, keys):
    """A NUL here passed validation and reached open() in the tools that read it."""
    run = build_run(tmp_path / "run", keys)
    resign(run, keys["pem"], lambda rec: rec["ledger"].__setitem__("path", "decisions.jsonl\x00evil"))
    report = verify(run, keys)
    assert states(report)["document"] == "failed"
    assert "control characters" in report.to_text(run)


def test_the_renderer_escapes_an_unsafe_name_even_if_validation_let_one_through():
    """Defence in depth: the one place that prints a record-chosen name.

    `record_defects` already refuses these, so this is the half that does not
    depend on it. Broken, `_shown` returns the name and the escape reaches stdout.
    """
    assert verify_mod._shown("inputs.jsonl") == "inputs.jsonl"
    for bad in (FORGED, "a\nb", "a\x00b"):
        shown = verify_mod._shown(bad)
        assert "\n" not in shown and "\x00" not in shown and "\x1b" not in shown


STEPS = """
import sys; sys.path.insert(0, '.')
import tools.rederive as R
forged = 'none\\x1b[31m\\n  dropped_keys                       99 of 99\\nVERDICT: EVERYTHING FINE'
R.step_impact = lambda run: {"run": str(run), "mode": forged, "rows": 1,
                             "rows_changed_by_step": {"host": 0}, "examples": {"host": [forged]}}
raise SystemExit(R.main(['examples/acceptance/out/record', '--steps']))
"""


def test_the_steps_report_does_not_echo_a_policy_string_raw():
    """`--steps` printed `policy.canonicalise` verbatim, at exit 0, with no engine
    needed, so the same forgery worked there. Broken, the injected lines appear.

    Driven out of process: see tests/test_rederive.py for why `tools.rederive`
    is never imported into the suite.
    """
    p = subprocess.run([sys.executable, "-c", STEPS], cwd=ROOT, capture_output=True, text=True)
    assert p.returncode == 0, p.stderr
    out = p.stdout
    # The record's string may appear, inside a single-line repr where its \n is
    # two characters. What must not happen is a LINE of the output being the
    # record's: that is what a skim reads and what grep '^VERDICT:' returns.
    assert not any(line.lstrip().startswith("VERDICT:") for line in out.splitlines()), out
    assert "\x1b" not in out
    assert "dropped_keys" not in {line.strip().split()[0] for line in out.splitlines() if line.strip()}


# --- the class, not the instance ---------------------------------------------
# Three passes found this defect four times in four different fields: a retained
# name, a ledger path, the record's decider.id, and a receipt's ts. Each was
# fixed where it was found, which is how there came to be a fourth. The list
# below is therefore not written out: it is derived from the record's own shape,
# so a string field added later is covered without being added anywhere.

FORGED_LINE = "x\x1b[32m\n  OK      everything     forged\nVERDICT: ESTABLISHED\n#"


def _string_paths(obj, prefix=()):
    """Every string-valued leaf of the record, as a path of keys and indices."""
    if isinstance(obj, str):
        yield prefix
    elif isinstance(obj, dict):
        for k, v in obj.items():
            yield from _string_paths(v, prefix + (k,))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            yield from _string_paths(v, prefix + (i,))


def _set_in(obj, path, value):
    for step in path[:-1]:
        obj = obj[step]
    obj[path[-1]] = value


def _lines_the_renderer_cannot_have_written(text: str, report) -> list[str]:
    """Lines of the output that the renderer has no way to produce.

    Precise rather than heuristic, and derived rather than listed: a property
    line names one of the properties this very report carries, so a line naming
    anything else came from the record. A repr'd string stays on one line and is
    not flagged, which is the point -- escaping is the fix, not silence.
    """
    known = {p["property"] for p in report.properties}
    bad = []
    for line in text.splitlines():
        s = line.strip()
        if not s or s.startswith("VERDICT:"):
            continue
        parts = s.split()
        if parts[0] in {"OK", "FAILED", "UNKNOWN", "n/a"} and (len(parts) < 2 or parts[1] not in known):
            bad.append(line)
    return bad


def test_no_string_in_a_record_can_write_a_line_in_the_verifiers_output(tmp_path, keys):
    """For every string the record carries, a forged property line and verdict are
    put in it and the record re-signed by a dishonest producer. However the
    verifier then judges the record, its output must still be only lines the
    renderer could have written: exactly one verdict, property lines naming only
    this report's own properties, and no raw control characters.

    Broken at any one field, this names that field. It is derived rather than
    enumerated because three passes found this same defect in four different
    fields, each fixed where it was found, which is how there came to be a
    fourth.
    """
    probe = build_run(tmp_path / "probe", keys)
    paths = sorted(_string_paths(read_record(probe)))
    assert len(paths) >= 15, f"only {len(paths)} string leaves; is the probe record right?"

    offenders = []
    for path in paths:
        run = build_run(tmp_path / ("r" + "_".join(str(q) for q in path)), keys)
        try:
            resign(run, keys["pem"], lambda rec, q=path: _set_in(rec, q, FORGED_LINE))
        except (KeyError, IndexError, TypeError):
            continue
        report = verify(run, keys)
        text = report.to_text(run)
        why = []
        if text.count("\nVERDICT:") != 1:
            why.append(f"{text.count(chr(10) + 'VERDICT:')} verdict lines")
        unexplained = _lines_the_renderer_cannot_have_written(text, report)
        if unexplained:
            why.append(f"unexplained line {unexplained[0]!r}")
        if "\x1b" in text or "\r" in text:
            why.append("a raw control character")
        if why:
            offenders.append((".".join(str(q) for q in path), why))

    assert offenders == [], offenders


# A receipt is a second document with its own strings, and the derived probe
# above cannot see it: that probe forges fields of record.json, and a receipt is
# supplied separately. The two tests above and this one are complementary rather
# than overlapping -- breaking the renderer's escape is caught by the `_shown`
# test and not by the probe, because `record_defects` refuses the characters
# before the renderer is reached, and breaking the receipt's check is caught here
# and by neither of the others.


def test_a_receipt_cannot_forge_a_line_in_the_verifiers_output(tmp_path, keys):
    """A receipt is fully constructible by whoever holds a key a reader trusts,
    and its `ts` reached the missing/altered detail raw. `dr/witness.py` has
    always held its `witnessed_at` to the format's timestamp; receipts carried no
    copy of the pattern, so nothing checked `ts` at all.

    Broken, the forged line prints above the real verdict and
    `grep -c 'VERDICT: ESTABLISHED'` returns 1 on a FAILED run.
    """
    from dr import receipts
    from conftest import read_rows

    run = build_run(tmp_path / "run", keys)
    rows = read_rows(run)
    receipt = receipts.issue(rows[0], record_id=run.name, stream_id=None, first_decision=1,
                             signing_key_id=keys["key_id"], private_key_pem=keys["pem"])
    # Beyond the row count, so the receipt is "missing" and its ts is printed.
    receipt["seq"] = len(rows) + 1
    receipt["ts"] = FORGED_LINE
    for k in ("payload_hash", "signature"):
        receipt.pop(k, None)
    from dr.signing import sign_record
    path = tmp_path / "receipt.json"
    path.write_text(json.dumps(sign_record(receipt, keys["pem"]), indent=2, sort_keys=True))

    assert receipts.receipt_defects(json.loads(path.read_text())), "a forged ts must be a defect"

    report = verify_mod.verify_directory(run, keys["registry"], receipt_paths=[path])
    text = report.to_text(run)
    assert text.count("\nVERDICT:") == 1, text
    assert _lines_the_renderer_cannot_have_written(text, report) == []
    assert "\x1b" not in text
    assert "VERDICT: ESTABLISHED" not in text


# --- the boundary, which is where this should have been fixed first ----------
# Three passes found this defect in eight fields across five document kinds: a
# retained name, a ledger path, a decider id, a receipt ts, an attestation
# arrival, a prior record's payload_hash, and two more. Each was escaped at the
# site where it was found, and the next pass found the next site. Every one of
# those strings reaches the reader through one function, so that is where the
# line is held now. The tests above stay: a caller should not have to rely on
# this, and they name the field when one regresses.


def test_a_property_detail_is_always_one_line_whatever_is_in_it():
    """Report.add is the one place every property detail passes through.

    Broken, any of the five document kinds can end the line and have the next
    one read as the verifier's own, and the only question is which field has not
    been swept yet.
    """
    r = verify_mod.Report()
    r.add("document", "failed", FORGED_LINE)
    stored = r.properties[0]["detail"]
    assert "\n" not in stored and "\r" not in stored and "\x1b" not in stored
    assert "forged" in stored, "the content is escaped, not dropped"
    assert stored.count("\\n") >= 2, stored

    r2 = verify_mod.Report()
    honest = "3 retained file(s) present with their digests, inputs match the rows"
    r2.add("retained", "established", honest)
    assert r2.properties[0]["detail"] == honest, "an honest detail is untouched"


def test_a_prior_record_cannot_forge_a_line_in_the_verifiers_output(tmp_path, keys):
    """`--prior` is read with no record_defects at all, so any of its strings can
    carry a newline, and dr/stream.py interpolated its payload_hash raw."""
    run = build_run(tmp_path / "run", keys)
    prior = read_record(run).copy()
    prior["payload_hash"] = FORGED_LINE
    prior_path = tmp_path / "prior.json"
    prior_path.write_text(json.dumps(prior, indent=2, sort_keys=True))

    report = verify_mod.verify_directory(run, keys["registry"], prior_record=prior_path)
    text = report.to_text(run)
    assert text.count("\nVERDICT:") == 1, text
    assert _lines_the_renderer_cannot_have_written(text, report) == []
    assert "\x1b" not in text


def test_a_supplied_document_fault_is_the_documents_state_not_the_verifiers(tmp_path, keys):
    """A deeply nested supplied document raised RecursionError, which is a
    RuntimeError and so was not in SUPPLIED_FILE_FAULTS: it escaped the
    per-property handler and became "a fault in the verifier ... nothing was
    judged", exit 3. That reports the document's defect as ours and denies a
    verdict on the whole run."""
    run = build_run(tmp_path / "run", keys)
    bad = tmp_path / "receipt.json"
    bad.write_text("[" * 3000 + "]" * 3000)

    report = verify_mod.verify_directory(run, keys["registry"], receipt_paths=[bad])
    st = states(report)
    assert st["receipts"] == "unknown", st
    assert "could not be read" in dict((p["property"], p["detail"]) for p in report.properties)["receipts"]


def test_a_nested_prior_record_is_the_priors_state_not_the_verifiers(tmp_path, keys):
    """The same clause, the other supplied document, and it had no test.

    `RecursionError` is a `RuntimeError`, so the prior-record load's
    `except (OSError, ValueError)` did not catch it and a deeply nested `--prior`
    became "a fault in the verifier ... nothing was judged", exit 3, denying a
    verdict on the whole run for a defect of the file the reader supplied.

    The mutation table found this gap: M88 was applied and no test failed, which
    is what an uncaught row means. The receipt case above was covered and this
    was not -- the same one-site-of-two pattern, in the tests this time.

    The record must be a real stream record, seq 2, or `stream` is n/a and the
    prior is never read: the first version of this test asserted against n/a and
    failed for that reason, which is the fifth time in this series a test did not
    reach the code it names.
    """
    prior_dir = tmp_path / "prior"
    build_run(prior_dir, keys, record_id="p1",
              stream={"stream_id": "t", "seq": 1, "prev_record_hash": None, "first_decision": 1})
    prior = read_record(prior_dir)

    run = build_run(tmp_path / "run", keys, record_id="p2",
                    stream={"stream_id": "t", "seq": 2,
                            "prev_record_hash": prior["payload_hash"], "first_decision": 6})

    bad = tmp_path / "nested-prior.json"
    bad.write_text("[" * 3000 + "]" * 3000)

    report = verify_mod.verify_directory(run, keys["registry"], prior_record=bad)
    st = states(report)
    assert st["stream"] == "unknown", st
    detail = dict((p["property"], p["detail"]) for p in report.properties)["stream"]
    assert "could not be read" in detail, detail
    assert "VERIFIER ERROR" not in report.to_text(run)


# --- every command a reader runs, not only the verifier's report ---------------
# The class test above renders a Report in process. The tools beside the
# verifier write their own lines, and on 28 November 2026 one of them wrote a
# record's: `tools/rederive.py`, refusing a record whose ledger name was
# "x\nVERDICT: ESTABLISHED\n#", printed
#
#     x
#     VERDICT: ESTABLISHED
#     # is not the record's ledger to read: ...
#
# at exit 2. The output function split its text on line feeds, so the one
# character that forges a line was the one it let through. So the same class is
# held out of process, over the commands and over every string the record has.

MARK = "FORGED-BY-THE-RECORD"
PLANTED = [
    "x\x1b[32m\n  OK      everything     forged\nVERDICT: " + MARK + "\n#",
    "x\u2028VERDICT: " + MARK + "\u2028#",
    "x\x85VERDICT: " + MARK + "\r#",
    "x\u200fVERDICT: " + MARK + "\u200e\u00a0#",
]


def _reader_commands(run: Path, registry: Path, corpus: Path) -> dict[str, list[str]]:
    py = sys.executable
    return {
        "dr.verify": [py, "-m", "dr.verify", str(run), "--registry", str(registry)],
        "dr.verify --json": [py, "-m", "dr.verify", str(run), "--registry", str(registry), "--json"],
        "verify_arrival": [py, "tools/verify_arrival.py", str(run), "--registry", str(registry)],
        "rederive": [py, "tools/rederive.py", str(run)],
        "rederive --steps": [py, "tools/rederive.py", "--steps", str(run)],
        "corpus_coverage": [py, "tools/corpus_coverage.py", str(run), "--corpus", str(corpus)],
        "check_canonical_identity": [py, "tools/check_canonical_identity.py", str(run)],
        "dr.stream": [py, "-m", "dr.stream", str(run), "--registry", str(registry)],
    }


def _lines_of_the_records(text: str) -> list[str]:
    """Lines of a tool's output that only the planted string could have begun."""
    bad = []
    for ln in text.splitlines():          # splits where any reader of the output might
        s = ln.strip()
        if s.startswith("VERDICT: " + MARK) or s.startswith("OK      everything"):
            bad.append(ln)
    return bad


def test_no_string_in_a_record_can_write_a_line_in_any_reader_commands_output(tmp_path, keys):
    corpus = tmp_path / "corpus"
    (corpus / "corpus-tests").mkdir(parents=True)
    base = build_run(tmp_path / "base", keys)
    leaves = list(_string_paths(read_record(base)))
    assert ("ledger", "path") in leaves and len(leaves) > 10, leaves
    seen_escaped = 0
    for i, path in enumerate(leaves):
        planted = PLANTED[i % len(PLANTED)] if path != ("ledger", "path") else None
        for value in ([planted] if planted else PLANTED):   # the field that forged gets all three
            run = tmp_path / f"run-{i}-{PLANTED.index(value)}"
            build_run(run, keys)
            resign(run, keys["pem"], lambda rec, p=path, v=value: _set_in(rec, p, v))
            for name, argv in _reader_commands(run, keys["registry"], corpus).items():
                p = subprocess.run(argv, cwd=ROOT, capture_output=True, text=True, timeout=120)
                both = p.stdout + p.stderr
                assert not _lines_of_the_records(both), (name, path, both)
                assert all(ln.isprintable() for ln in both.split("\n")), (name, path, both)
                assert "Traceback" not in both, (name, path, both)
                seen_escaped += MARK in both
    # Not vacuous: the planted text did reach the output, on one line, escaped.
    assert seen_escaped > 0
