"""A record does not choose a file on the reader's machine.

A reader runs this code on a record somebody else made, so every name the record
supplies is the reader's exposure. Two places took one verbatim until
24 November 2026, both found by the hostile-record pass of 23 November 2026:

- `retained` names a file, and both `Path.is_file()` and `digest_file` follow
  symlinks. A record could name a link to any absolute path, have the reader
  confirm that file's digest, and be reported ESTABLISHED over a file that is
  not the record's. Where the digest did not match, the reader printed the
  external file's true digest, which is a content oracle for its machine.
- `rederive`'s conformance corpus root allow-listed only the `$VAR` forms, so a
  literal path such as `/etc` was taken verbatim: the tool confirmed a
  record-named file's digest under it and then read the file.

The refusal has to be a statement about the record. `retained` failed, not
unknown, because a link out of the directory is not "the reader's copy lacks
this file"; and not exit 3, because nothing is wrong with the verifier.
"""

from __future__ import annotations

import os
import signal
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dr.canonical import digest_file  # noqa: E402

from conftest import build_run, read_record, resign, states, verify  # noqa: E402


def _run_with_a_symlinked_retained_file(tmp_path, keys, *, digest: str | None):
    """A run whose record names a symlink pointing outside the directory.

    `digest=None` records the link target's true digest, which is the case that
    was reported established. A wrong digest is the oracle case.
    """
    outside = tmp_path / "not-the-records.txt"
    outside.write_text("a file that belongs to the reader, not to the record\n")
    run = build_run(tmp_path / "run", keys)
    (run / "borrowed").symlink_to(outside)
    want = digest_file(outside, argument=True) if digest is None else digest
    resign(run, keys["pem"], lambda rec: rec["retained"].__setitem__("borrowed", want))
    return run, outside


def test_a_retained_symlink_is_refused_even_when_its_digest_matches(tmp_path, keys):
    """Broken, this is VERDICT ESTABLISHED over a file the record does not own."""
    run, _ = _run_with_a_symlinked_retained_file(tmp_path, keys, digest=None)
    report = verify(run, keys)
    assert states(report)["retained"] == "failed"
    text = report.to_text(run)
    assert "borrowed: not a file inside the run directory" in text
    assert "VERDICT: ESTABLISHED" not in text


def test_a_retained_symlinks_target_digest_is_never_printed(tmp_path, keys):
    """Broken, the reader prints the true digest of a file of its own choosing."""
    run, outside = _run_with_a_symlinked_retained_file(
        tmp_path, keys, digest="sha256:" + "0" * 64
    )
    report = verify(run, keys)
    leaked = digest_file(outside, argument=True)
    assert states(report)["retained"] == "failed"
    assert leaked not in report.to_text(run)
    assert leaked not in report.to_json(run)


def test_a_retained_file_inside_the_directory_is_unaffected(tmp_path, keys):
    """The other side of the line: an ordinary retained file still verifies."""
    run = build_run(tmp_path / "run", keys)
    assert "inputs.jsonl" in read_record(run)["retained"]
    assert states(verify(run, keys))["retained"] == "established"


# `tools.rederive` is driven out of process: importing it installs a meta-path
# finder that refuses `emitters.*` for the life of the process, which would block
# the tests that exercise the emitters. See tests/test_rederive.py.
RESOLVE = """
import sys; sys.path.insert(0, '.')
import tools.rederive as R
root, why = R._resolve_corpus(%r)
print(repr((root is None, why)))
"""


def _resolve(policy, env=None):
    p = subprocess.run([sys.executable, "-c", RESOLVE % (policy,)], cwd=ROOT,
                       capture_output=True, text=True, env={**{"PATH": "/usr/bin:/bin"}, **(env or {})})
    assert p.returncode == 0, p.stderr
    return eval(p.stdout.strip())


def test_a_conformance_corpus_root_is_only_a_name_the_table_holds():
    """Broken, a literal root is taken verbatim and a file under it is read.

    The name was "only a named variable" until the vendored corpus was
    authorised by name: a record this repository ships names
    `vendor/cedar-integration-tests`, and refusing it meant `rederive` exited 2
    on that record while `dr.verify --replay` reported ESTABLISHED. The rule is
    now a fixed table of three names in `dr/corpus.py`, and a name outside it is
    refused exactly as a literal path was."""
    refused, why = _resolve({"corpus": "cedar-integration-tests", "root": "/etc", "files": {}})
    assert refused and "this corpus is read under" in why and "/etc" in why

    for root in (None, 42, "", "./relative", "/", "/home", "vendor/../etc",
                 "$A_SECRET_OF_THE_READERS"):
        assert _resolve({"root": root, "files": {}})[0], root


def test_a_named_corpus_variable_is_still_read(tmp_path):
    """The other side: the documented form still resolves."""
    refused, why = _resolve({"corpus": "cedar-integration-tests",
                             "root": "$CEDAR_DRT_ROOT", "files": {}},
                            env={"CEDAR_DRT_ROOT": str(tmp_path)})
    assert not refused and "all 0 named file digests match" in why, why


def test_the_ledger_is_not_a_link_out_of_the_run_directory(tmp_path, keys):
    """The ledger is a record-chosen file reference exactly as a retained name is.

    The containment guard was applied to `retained` and not here, so a ledger
    could be a link to a file outside the directory the reader was asked to
    check and the run still reported ESTABLISHED, exit 0. Found by the second
    hostile-record pass, 24 November 2026, after the first pass's finding was
    fixed in one of the two places that needed it.
    """
    run = build_run(tmp_path / "run", keys)
    rows = (run / "decisions.jsonl").read_bytes()
    outside = tmp_path / "elsewhere.jsonl"
    outside.write_bytes(rows)
    (run / "decisions.jsonl").unlink()
    (run / "decisions.jsonl").symlink_to(outside)

    report = verify(run, keys)
    st = states(report)
    assert st["chain"] == "failed"
    text = report.to_text(run)
    assert "not a file inside this directory" in text
    assert "VERDICT: ESTABLISHED" not in text


def test_a_ledger_too_large_to_read_is_the_files_state_not_a_crash(tmp_path, keys, monkeypatch):
    """Every row is parsed, so a ledger's size is the reader's memory: a 52 MB
    ledger cost 128 MB of resident memory, linear and uncapped. Bounded now, and
    the bound is a statement about the file rather than a traceback."""
    from dr.canonical import LedgerTooLarge, read_jsonl

    big = tmp_path / "big.jsonl"
    big.write_text('{"a": 1}\n' * 2000)
    monkeypatch.setattr("dr.canonical.MAX_LEDGER_BYTES", 100)
    with pytest.raises(LedgerTooLarge) as e:
        read_jsonl(big, argument=True)
    assert "DR_MAX_LEDGER_BYTES" in str(e.value)

    monkeypatch.setattr("dr.canonical.MAX_LEDGER_BYTES", 10 ** 9)
    assert len(read_jsonl(big, argument=True)) == 2000


def test_a_corpus_file_is_not_read_outside_its_root():
    """The root is a named variable (above), and each file under it is the
    record's name too: `rp / f` follows an absolute f or a `..` straight out of
    the corpus root, and the digest match was then reported as "all digests
    match" over a file outside the corpus. Finding F3, 24 November 2026 -- the
    literal root was fixed first and per-file traversal within a valid root was
    the half that was missed."""
    for name in ("../escape.txt", "/etc/hostname", "a/../../escape.txt"):
        refused, why = _resolve({"corpus": "cedar-integration-tests",
                                 "root": "$CEDAR_DRT_ROOT", "files": {name: "sha256:" + "0" * 64}},
                                env={"CEDAR_DRT_ROOT": "/tmp"})
        assert refused, (name, why)
        assert "outside the corpus root" in why, (name, why)


def test_a_corpus_file_under_the_root_is_still_read(tmp_path):
    """The other side of the line: an ordinary relative name still resolves."""
    import hashlib
    (tmp_path / "sub").mkdir()
    f = tmp_path / "sub" / "case.json"
    f.write_text('{"requests": []}')
    want = "sha256:" + hashlib.sha256(f.read_bytes()).hexdigest()
    refused, why = _resolve({"corpus": "cedar-integration-tests", "root": "$CEDAR_DRT_ROOT",
                             "files": {"sub/case.json": want}},
                            env={"CEDAR_DRT_ROOT": str(tmp_path)})
    assert not refused and "all 1 named file digests match" in why, why



# --- the files a conformance policy names, as well as its root -----------------
# The root became a name the table holds on 28 November 2026. The names under it
# were still joined to it and read: three deciders each checked the corpus in
# their constructor with `(self.root / p).exists()` and a digest of
# `(self.root / p).read_bytes()`, and `root / p` with an absolute `p` is `p`.
# Measured the same day with `dr.verify --replay`, on records whose policy names
# one file: a FIFO elsewhere, and the verifier did not return; `/dev/zero`, and
# it read until memory ran out; a file elsewhere with its true digest, and the
# file was read and its digest confirmed.

class _StillReading(Exception):
    """Not an OSError, so nothing under test can take it for the file's fault."""


def _within(secs=3):
    import contextlib

    @contextlib.contextmanager
    def ctx():
        def ring(_sig, _frm):
            raise _StillReading("a named corpus file was opened where the record pointed")
        old = signal.signal(signal.SIGALRM, ring)
        signal.alarm(secs)
        try:
            yield
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
    return ctx()


def _a_corpus_and_what_is_outside_it(tmp_path):
    import hashlib
    root = tmp_path / "corpus"
    (root / "sub").mkdir(parents=True)
    honest = root / "sub" / "case.json"
    honest.write_text('{"requests": []}')
    elsewhere = tmp_path / "elsewhere.txt"
    elsewhere.write_text("the reader's own file")
    fifo = tmp_path / "a-fifo"
    os.mkfifo(fifo)
    os.mkfifo(root / "a-fifo-inside")
    (root / "linked").symlink_to(tmp_path, target_is_directory=True)
    sha = lambda f: "sha256:" + hashlib.sha256(f.read_bytes()).hexdigest()
    hostile = {
        "absolute, a file elsewhere with its true digest": (str(elsewhere), sha(elsewhere)),
        "absolute, a FIFO": (str(fifo), "sha256:" + "0" * 64),
        "climbs out": ("../elsewhere.txt", sha(elsewhere)),
        "through a linked directory": ("linked/elsewhere.txt", sha(elsewhere)),
        "a FIFO inside the root": ("a-fifo-inside", "sha256:" + "0" * 64),
    }
    return root, ("sub/case.json", sha(honest)), hostile


def test_the_files_a_policy_names_are_read_only_beneath_the_corpus_root(tmp_path):
    from dr.corpus import files_that_differ

    root, (name, want), hostile = _a_corpus_and_what_is_outside_it(tmp_path)
    assert files_that_differ(root, {name: want}) == []
    assert files_that_differ(root, {name: "sha256:" + "0" * 64, "absent.json": want}) == [name, "absent.json"]
    for what, (bad, digest) in hostile.items():
        with _within():
            with pytest.raises(ValueError) as e:       # the record's defect, never a hang and never a match
                files_that_differ(root, {name: want, bad: digest})
        assert "elsewhere" not in str(e.value) or "inside" in str(e.value), (what, str(e.value))


CONFORMANCE_DECIDERS = {
    "emitters/cedar_conformance.py": ("emitters.cedar_conformance", "Decider", "cedar-integration-tests", "CEDAR_DRT_ROOT"),
    "emitters/opa_conformance.py": ("emitters.opa_conformance", "Decider", "opa-test-cases", "OPA_TESTDATA_ROOT"),
    "emitters/cedar_lean.py": ("emitters.cedar_lean", "ConformanceDecider", "cedar-integration-tests", "CEDAR_DRT_ROOT"),
}


@pytest.mark.parametrize("path", sorted(CONFORMANCE_DECIDERS))
def test_a_conformance_decider_does_not_open_a_file_where_the_policy_points(path, tmp_path, monkeypatch):
    """Each decider, built from a policy that names a file outside its corpus.
    Broken, the FIFO case does not return and the bound fails it."""
    import importlib

    module, cls, corpus, variable = CONFORMANCE_DECIDERS[path]
    mod = importlib.import_module(module)
    if module == "emitters.cedar_conformance" and mod.cedarpy is None:
        pytest.skip("cedarpy is not installed; this decider refuses before it reads anything")
    root, (name, want), hostile = _a_corpus_and_what_is_outside_it(tmp_path)
    monkeypatch.setenv(variable, str(root))
    for what, (bad, digest) in hostile.items():
        policy = {"corpus": corpus, "root": "$" + variable, "files": {name: want, bad: digest}}
        with _within():
            with pytest.raises(ValueError):
                getattr(mod, cls)(policy)


@pytest.mark.parametrize("path", sorted(CONFORMANCE_DECIDERS))
def test_each_conformance_decider_checks_its_corpus_through_the_one_function(path):
    """Held in the source as well, because the cedarpy decider cannot be built
    where cedarpy is absent and the reader's own suite runs there."""
    src = (ROOT / path).read_text(encoding="utf-8")
    assert '_corpus.files_that_differ(self.root, policy["files"])' in src, path
    assert "self.root / " not in src, path


def _bounded(secs=2):
    """A context that fails rather than hangs, and rather than aborting the run.

    `signal.alarm` on its own delivers SIGALRM with no handler, which terminates
    the process: pytest records no failure and the whole run dies with "Alarm
    clock". Measured, by dropping O_NONBLOCK and watching this
    file exit 142. A handler that raises is what turns a hang into a failure.
    """
    import contextlib

    @contextlib.contextmanager
    def ctx():
        def ring(_sig, _frm):
            raise TimeoutError("the reader blocked; a guard that stops it is gone")
        old = signal.signal(signal.SIGALRM, ring)
        signal.alarm(secs)
        try:
            yield
        finally:
            signal.alarm(0)
            signal.signal(signal.SIGALRM, old)
    return ctx()


def test_the_reader_itself_refuses_anything_but_a_regular_file(tmp_path):
    """The guard is in `read_jsonl`, which every ledger read goes through.

    `dr/verify.py` had a containment check on the ledger and five other reader
    call sites did not: `tools/verify_arrival.py` reads the record's ledger three
    times and `tools/record_files.py` once, all unguarded, so `rederive` and
    `verify_arrival` read and parsed files outside the directory they were given
    while `dr.verify` refused the same directory. Three passes found that class at
    six sites one at a time. Broken, the sixth site is the next finding.

    This tree contains no symlink at all, measured, so nothing honest is refused.
    """
    from dr.canonical import NotAFileOfItsOwn, read_jsonl

    real = tmp_path / "real.jsonl"
    real.write_text('{"a": 1}\n')
    link = tmp_path / "link.jsonl"
    link.symlink_to(real)

    assert read_jsonl(real, argument=True) == [(1, '{"a": 1}')]
    with pytest.raises(NotAFileOfItsOwn) as e:
        read_jsonl(link, root=link.parent)
    assert "is a symbolic link" in str(e.value)

    # And the predicate is "a regular file", not "not a link": asking the
    # narrower question let a FIFO hang tools/verify_arrival.py indefinitely and
    # let /dev/zero past the byte bound, because a device's st_size is 0.
    #
    # The FIFO used to go to a predicate that opened nothing, because
    # `read_jsonl` would block on open and this test would hang rather than
    # fail. `read_named` passes O_NONBLOCK, so the real reader returns from open on
    # a FIFO and can be used directly. The alarm is what keeps that honest: if
    # the flag is ever dropped, this fails in a second instead of hanging.
    from dr.canonical import read_named

    fifo = tmp_path / "fifo.jsonl"
    os.mkfifo(fifo)
    for bad in (link, fifo, tmp_path):
        with _bounded(), pytest.raises(NotAFileOfItsOwn):
            read_named(bad.parent, bad.name)


def test_a_linked_ledger_is_the_records_defect_and_not_the_tools(tmp_path, keys):
    """And the refusal must be a statement about the record. Unwrapped, it reached
    `rederive`'s broad guard and printed "a fault in the verifier ... nothing was
    re-derived" at exit 3 -- our defect's code for the record's defect."""
    from tools.record_files import NotTheRecords, the_records_own

    run = build_run(tmp_path / "run", keys)
    rows = (run / "decisions.jsonl").read_bytes()
    outside = tmp_path / "elsewhere.jsonl"
    outside.write_bytes(rows)
    (run / "decisions.jsonl").unlink()
    (run / "decisions.jsonl").symlink_to(outside)

    with pytest.raises(NotTheRecords) as e:
        the_records_own(run)
    assert "is a symbolic link" in str(e.value)


def test_a_ledger_line_that_is_not_json_is_the_records_defect(tmp_path, keys):
    """Same wrapper, the other cause: a per-line parse failure was unwrapped too."""
    from tools.record_files import NotTheRecords, the_records_own

    run = build_run(tmp_path / "run", keys)
    with (run / "decisions.jsonl").open("a") as f:
        f.write("not json\n")
    with pytest.raises(NotTheRecords) as e:
        the_records_own(run)
    assert "not the record's ledger to read" in str(e.value)


def test_verify_arrival_reads_only_the_ledger_inside_the_directory(tmp_path, keys):
    """This tool reads the record's ledger three times, reloads record.json
    itself, and never re-applies record_defects, so none of dr/verify.py's guards
    reached it: a record naming `../OUTSIDE/secret.jsonl` had that file read and
    a parse error from it printed, which carries its content to stdout.

    `read_jsonl` refuses anything but a regular file, which stops a link, a FIFO
    and a device; it cannot know which directory the path was meant to stay in,
    so containment is checked here. Broken, the marker from outside appears.
    """
    import tools.verify_arrival as va

    run = build_run(tmp_path / "run", keys)
    outside = tmp_path / "OUTSIDE"
    outside.mkdir()
    (outside / "secret.jsonl").write_text('{"MARKER_FROM_OUTSIDE": 1, "MARKER_FROM_OUTSIDE": 2}\n')

    rec = read_record(run)
    rec["ledger"]["path"] = "../OUTSIDE/secret.jsonl"
    with pytest.raises(ValueError) as e:
        va._the_records_ledger(run, rec)
    assert "not inside this directory" in str(e.value)

    rec["ledger"]["path"] = "/etc/hostname"
    with pytest.raises(ValueError):
        va._the_records_ledger(run, rec)

    rec["ledger"]["path"] = "decisions.jsonl"
    assert va._the_records_ledger(run, rec) == run / "decisions.jsonl"


def test_a_ledger_row_nested_past_the_limit_is_the_ledgers_defect(tmp_path, keys):
    """RecursionError is a RuntimeError, so load_rows did not catch it where it
    catches every other unparseable line, and it escaped to the verifier's own
    guard: "a fault in the verifier ... nothing was judged", exit 3, for a file
    the record signed. Two malformed ledgers, two different exit codes, and the
    deeper one called ours."""
    from dr.rows import RowError, load_rows

    run = build_run(tmp_path / "run", keys)
    (run / "decisions.jsonl").write_text('{"a":' * 100000 + "1" + "}" * 100000 + "\n")
    with pytest.raises(RowError) as e:
        load_rows(run / "decisions.jsonl", run)
    assert "not JSON" in str(e.value) and "limit" in str(e.value)


def test_digest_file_requires_a_regular_file_too(tmp_path):
    """The predicate went into `read_jsonl` and not into `digest_file`.

    So a retained `policy.json` pointing at /dev/zero spun `tools/rederive.py`
    and `tools/corpus_coverage.py` forever, and a FIFO blocked them on open,
    while `dr.verify` over the same directory refused it cleanly through its own
    retained loop -- one directory, two tools, one of them hanging. Both readers
    now ask `dr.canonical.a_file_of_its_own`.

    A symlink, not a FIFO, used to be what was pointed at the readers here:
    without the guard a FIFO blocked the test itself, so it would hang rather
    than fail. `read_named` passes O_NONBLOCK, so the FIFO and the directory go to
    the reader too, under an alarm that fails rather than hangs if the flag is
    ever dropped.
    """
    from dr.canonical import NotAFileOfItsOwn, digest_file, read_jsonl, read_named

    real = tmp_path / "real.json"
    real.write_text('{"a": 1}')
    assert digest_file(real, argument=True).startswith("sha256:")

    link = tmp_path / "link.json"
    link.symlink_to(real)
    for reader in (digest_file, read_jsonl):
        with pytest.raises(NotAFileOfItsOwn):
            reader(link, root=link.parent)

    fifo = tmp_path / "fifo.json"
    os.mkfifo(fifo)
    for bad in (link, fifo, tmp_path):
        with _bounded(), pytest.raises(NotAFileOfItsOwn):
            read_named(bad.parent, bad.name)
    assert len(read_named(real.parent, real.name)) == 8


def test_a_retained_file_that_is_not_regular_is_the_records_defect(tmp_path, keys):
    """And the refusal is the record's, not the tool's: unwrapped it reached the
    broad guard and was announced as "a fault in the verifier", exit 3."""
    from tools.record_files import NotTheRecords, the_records_own

    run = build_run(tmp_path / "run", keys)
    policy = run / "policy.json"
    moved = run / "policy-real.json"
    policy.rename(moved)
    os.mkfifo(policy)

    # Under an alarm, because this scenario is the hang: without the guard,
    # digest_file blocks on open() forever and this test would hang rather than
    # fail. A hanging test is not a failing one, and a break-check that reads a
    # timeout as a pass would have missed it.
    def _too_slow(signum, frame):
        raise AssertionError("the_records_own blocked on a FIFO instead of refusing it")

    old_handler = signal.signal(signal.SIGALRM, _too_slow)
    signal.alarm(10)
    try:
        with pytest.raises(NotTheRecords) as e:
            the_records_own(run)
        assert "not the record's to read" in str(e.value)
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old_handler)
        policy.unlink()
        moved.rename(policy)


def test_an_unparseable_record_json_is_the_records_defect(tmp_path, keys):
    """This read sat outside every handler, so an unparseable record.json was
    announced as the tool's own fault."""
    from tools.record_files import NotTheRecords, the_records_own

    run = build_run(tmp_path / "run", keys)
    (run / "record.json").write_text("{not json")
    with pytest.raises(NotTheRecords) as e:
        the_records_own(run)
    assert "record.json is not the record's to read" in str(e.value)
