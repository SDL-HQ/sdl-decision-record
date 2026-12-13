"""A write beneath a directory a caller named goes through one function.

The read side got three adversarial passes and the write side got none, which
is the asymmetry this closes. A write through a link leaves the reader's
machine changed rather than merely read, so it is the worse half.

Measured on 28 November 2026, before this change. A record whose
`decisions.jsonl` is a link to a file elsewhere:

    $ python3 examples/acceptance/forge.py tamper-row <record> 1
    row 1 of <record>: outcome flipped on disk, hashes left as they were
    $ echo $?
    0

The flip landed in the file the link pointed at, outside the record, and the
tool reported success. `rewrite_jsonl` read through `read_named`, which refuses
exactly this, and then wrote with `Path.write_text`, which does not.

Why the reader-run set's own walk did not catch it. That walk is reads only,
deliberately: a write into a directory a producer named is what a producer does
to its own output, and flagging those would bury the question. So this walk is
separate, over the same set, with every write in it placed.

The two entry points differ in one flag and it is not `O_NOFOLLOW`. `O_CREAT`
is in `write_argument` and not in `write_named`, because an output a caller
names may not exist yet, while a file a record holds does: a `write_named` to a
name the directory lacks is refused rather than created, which is the stronger
property for the two tools that have it and costs them nothing.

Breaking this: write with `Path.write_text` at any site in the table below;
drop `O_NOFOLLOW` from the final component; resolve the path and then open it.
"""

from __future__ import annotations

import ast
import os
import signal
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dr.canonical import (  # noqa: E402
    LedgerTooLarge,
    NotAFileOfItsOwn,
    OutsideTheRoot,
    ReaderDeclined,
    read_named,
    write_argument,
    write_named,
)
from tools.reader_run import reader_run_files  # noqa: E402

#: Verbs that change the filesystem. `replace` and `rename` are here although a
#: syntax tree cannot tell `Path.replace` from `str.replace`: the string sites
#: are three, they are in the table with their reason, and a path one arriving
#: later has to be placed rather than passing unseen.
VERBS = {"write_text", "write_bytes", "mkdir", "copytree", "copy", "copy2",
         "rmtree", "unlink", "rmdir", "touch", "replace", "rename",
         "makedirs", "remove"}

#: file -> (kind, sites). Kinds, with what the code does:
#:
#: the one place -- the two write functions. The reads beside them are reads:
#:   `os.open` takes flags, and `_writes` asks which flags rather than looking
#:   for letters in the expression.
#: its own new directory -- a producer writing into a directory it created
#:   itself, or into the temporary directory a decider holds for an engine. The
#:   caller never names the file.
#: its own log -- the attester appending to the log it keeps.
#: creates the output -- brings a directory into being, rather than writing
#:   beneath one that is there.
#: not a path -- `str.replace`, flagged because the tree cannot tell.
WRITES: dict[str, tuple[str, int]] = {
    # write_named: the new file's creation, the write into it, the move of the
    # name onto it, and its removal if that did not happen. write_argument: one.
    "dr/canonical.py": ("the one place", 5),
    "dr/emit.py": ("its own new directory", 5),
    "emitters/_cli.py": ("its own new directory", 2),
    "emitters/cedar_lean.py": ("its own new directory", 4),
    "emitters/opa.py": ("its own new directory", 3),
    "emitters/opa_conformance.py": ("its own new directory", 4),
    "tools/arrive.py": ("its own log", 1),
    # The copy, under a name of the tool's own; the move of that name to the
    # output path when the copy is whole; and its removal when it is not.
    "tools/truncate.py": ("creates the output", 3),
    "examples/cedar/compare.py": ("not a path", 1),
}
#: `emitters/opa.py` carries two of the string sites and three real writes.
ALSO_NOT_A_PATH = {"emitters/opa.py": 2}

KINDS = {"the one place", "its own new directory", "its own log",
         "creates the output", "not a path"}


#: `os.open` takes flags rather than a mode, and these are the ones that write.
WRITING_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")


def _mode(call: ast.Call):
    """The second positional argument or `mode=`, as source text."""
    return next((ast.unparse(a) for a in call.args[1:2]), None) or next(
        (ast.unparse(k.value) for k in call.keywords if k.arg == "mode"), None)


def _writes(call: ast.Call, dotted: str):
    """Whether an `open` call writes, read from its mode rather than guessed.

    The first version asked whether any of `w`, `a` or `x` appeared anywhere in
    the second argument's source. For `os.open` that argument is a flag
    expression, and `getattr(os, "O_NOFOLLOW", 0)` contains an `a`, so all
    three read-only `os.open` calls in `dr/canonical.py` counted as writes.
    They were in the table, so the count held and the three were wrong."""
    mode = _mode(call)
    if mode is None:
        return None
    if dotted.endswith("os.open") or "O_" in mode:
        return ("open " + mode) if any(f in mode for f in WRITING_FLAGS) else None
    if mode.startswith(("'", '"')) and any(c in mode for c in "wax"):
        return "open " + mode
    return None


def _sites(name: str) -> list[tuple[int, str]]:
    found = []
    for n in ast.walk(ast.parse((ROOT / name).read_text(encoding="utf-8"))):
        if not isinstance(n, ast.Call):
            continue
        f = n.func
        attr = f.attr if isinstance(f, ast.Attribute) else (
            f.id if isinstance(f, ast.Name) else None)
        if attr in VERBS:
            found.append((n.lineno, attr))
        elif attr == "open":
            kind = _writes(n, ast.unparse(f))
            if kind:
                found.append((n.lineno, kind))
    return sorted(found)


def test_every_write_in_the_set_is_placed():
    """A new raw write fails here until somebody says which kind it is."""
    found = {name: _sites(name) for name in reader_run_files()
             if name.endswith(".py")}
    unplaced = {k: v for k, v in found.items() if v and k not in WRITES}
    assert not unplaced, (
        "a write in the reader-run set that nothing has placed. Either route it "
        f"through dr.canonical or add it to WRITES with its kind: {unplaced}")
    gone = {k for k in WRITES if not found.get(k)}
    assert not gone, f"placed and no longer there; remove it: {sorted(gone)}"


@pytest.mark.parametrize("name", sorted(WRITES))
def test_each_placed_file_has_the_kind_and_the_count_it_was_placed_with(name):
    """The count is the part that catches drift: a site added to a file already
    in the table would otherwise arrive silently."""
    kind, count = WRITES[name]
    assert kind in KINDS, (name, kind)
    assert len(_sites(name)) == count + ALSO_NOT_A_PATH.get(name, 0), (
        name, _sites(name))


#: The two tools that write beneath a directory a caller handed them, and what
#: each writes. Both were `Path.write_text` before 28 November 2026.
THROUGH_THE_FUNCTIONS = {
    "examples/acceptance/forge.py": 4,   # three named, one argument
    "tools/truncate.py": 3,              # the ledger, the inputs, the record
}


@pytest.mark.parametrize("name", sorted(THROUGH_THE_FUNCTIONS))
def test_the_tools_that_write_into_someone_elses_record_go_through_them(name):
    """Stated the other way round from the table above, because "no raw write"
    is satisfied by a file that writes nothing at all. These two write, and the
    count says through what."""
    calls = [n.func.id for n in ast.walk(ast.parse((ROOT / name).read_text(encoding="utf-8")))
             if isinstance(n, ast.Call) and isinstance(n.func, ast.Name)
             and n.func.id in ("write_named", "write_argument")]
    assert len(calls) == THROUGH_THE_FUNCTIONS[name], (name, calls)
    # and nothing writes a file beside them. `tools/truncate.py` keeps one
    # `copytree`, which brings the output directory into being; it is placed in
    # WRITES above and is not a write beneath a directory that was there.
    left = [s for s in _sites(name)
            if s[1] in ("write_text", "write_bytes") or s[1].startswith("open ")]
    assert not left, (name, left)


# --- what the two functions do, measured ---------------------------------


class Blocked(Exception):
    """Not an `OSError`: `TimeoutError` is one, and the read side's bound was
    swallowed by the code under test for exactly that reason."""


@pytest.fixture
def rec(tmp_path):
    rec = tmp_path / "rec"
    rec.mkdir()
    (rec / "honest.json").write_text('{"a": 1}\n', encoding="utf-8")
    (rec / "sub").mkdir()
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "theirs.txt").write_text("not the record's\n", encoding="utf-8")
    os.symlink(tmp_path / "outside", rec / "sub_out")
    os.symlink(tmp_path / "outside" / "theirs.txt", rec / "a_link")
    os.mkfifo(rec / "a_fifo")
    return rec


def _untouched(tmp_path):
    return (tmp_path / "outside" / "theirs.txt").read_text() == "not the record's\n"


def test_a_name_inside_the_root_is_written(rec):
    write_named(rec, "honest.json", '{"a": 2}\n')
    assert read_named(rec, "honest.json") == b'{"a": 2}\n'
    write_named(rec, "honest.json", b'{"a": 3}\n')  # bytes too
    assert read_named(rec, "honest.json") == b'{"a": 3}\n'


def test_a_link_as_the_final_component_is_not_written_through(rec, tmp_path):
    """The case measured in the docstring."""
    with pytest.raises(NotAFileOfItsOwn) as e:
        write_named(rec, "a_link", "TAMPERED\n")
    assert "is a symbolic link" in str(e.value)
    assert _untouched(tmp_path)


def test_a_linked_directory_component_does_not_stay_inside(rec, tmp_path):
    with pytest.raises(OutsideTheRoot) as e:
        write_named(rec, "sub_out/theirs.txt", "TAMPERED\n")
    assert "through a link" in str(e.value)
    assert _untouched(tmp_path)


def test_a_name_that_climbs_or_is_absolute_is_refused(rec, tmp_path):
    for name in ("../outside/theirs.txt", "/tmp/anything", "sub/../../outside/theirs.txt"):
        with pytest.raises(OutsideTheRoot):
            write_named(rec, name, "TAMPERED\n")
    assert _untouched(tmp_path)


def test_a_name_the_directory_does_not_hold_is_refused_and_not_created(rec):
    """No `O_CREAT`. A file a record holds is there; a name it does not hold is
    a mistake, and creating it would make the mistake look like a record."""
    with pytest.raises(NotAFileOfItsOwn) as e:
        write_named(rec, "invented.json", "x")
    assert "No such file" in str(e.value)
    assert not (rec / "invented.json").exists()


def test_a_fifo_is_refused_and_does_not_block(rec):
    """`O_NONBLOCK` is on the write too. Without it this hangs on a FIFO with no
    reader, and `signal.alarm` with no handler would end the process at 142 with
    pytest recording nothing."""
    def ring(_sig, _frm):
        raise Blocked("the writer blocked; the non-blocking flag is gone")
    old = signal.signal(signal.SIGALRM, ring)
    signal.alarm(2)
    try:
        with pytest.raises(NotAFileOfItsOwn):
            write_named(rec, "a_fifo", "x")
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


def test_the_bound_is_the_writers_own_and_not_the_documents(rec):
    with pytest.raises(LedgerTooLarge) as e:
        write_named(rec, "honest.json", "z" * 200, limit=10)
    assert isinstance(e.value, ReaderDeclined)
    assert not isinstance(e.value, ValueError), (
        "a writer's own budget is a statement about the writer")
    assert read_named(rec, "honest.json") == b'{"a": 1}\n'


def test_an_output_a_caller_names_may_be_new_and_may_not_be_a_link(rec, tmp_path):
    """`write_argument`, the other half. A caller naming its own output is free
    to name one that does not exist; a link is still refused, because a tool
    that writes through one has written somewhere it did not say."""
    fresh = tmp_path / "fresh.json"
    write_argument(fresh, '{"new": true}\n')
    assert fresh.read_text() == '{"new": true}\n'
    with pytest.raises(NotAFileOfItsOwn):
        write_argument(rec / "a_link", "TAMPERED\n")
    assert _untouched(tmp_path)


@pytest.mark.parametrize("shape", ["a link to a file elsewhere", "a FIFO"])
def test_truncate_copies_a_run_of_files_and_nothing_a_link_points_at(shape, tmp_path):
    """`tools/truncate.py` begins by copying the run, and `shutil.copytree`
    follows links. Measured on 28 November 2026, on a run whose ledger was a
    link to a file elsewhere: the file's bytes were copied into the output, the
    copy was re-signed, and the tool reported success at exit 0. With a FIFO it
    ended in a traceback at exit 1. Now it refuses before creating anything."""
    import shutil
    import subprocess

    run, out = tmp_path / "run", tmp_path / "out"
    shutil.copytree(ROOT / "examples/out/stream-hour1", run)
    ledger = run / "decisions.jsonl"
    elsewhere = tmp_path / "elsewhere.jsonl"
    elsewhere.write_bytes(ledger.read_bytes())
    ledger.unlink()
    if shape == "a FIFO":
        os.mkfifo(ledger)
    else:
        ledger.symlink_to(elsewhere)
    p = subprocess.run([sys.executable, "tools/truncate.py", str(run), str(out), "--drop", "3",
                        "--key", "examples/keys/example-signing-key.pem"],
                       cwd=ROOT, capture_output=True, text=True, timeout=60, input="")
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr[-300:])
    assert "Traceback" not in p.stderr and "nothing was written" in p.stderr, p.stderr[-300:]
    assert not out.exists()


def test_a_file_with_a_second_name_gets_the_new_bytes_and_the_other_name_keeps_the_old(rec, tmp_path):
    """A hard link is a regular file, so the walk that refuses a symbolic link
    says nothing about it. Found by the second measurement of this branch, 28
    November 2026: with the ledger a second name for a file elsewhere,
    `examples/acceptance/forge.py tamper-row` exited 0 and the file elsewhere
    was changed.

    The write does not go into the file that is there. The name in the
    directory is moved onto a new file, so afterwards the two names are two
    files: this one holds what was written and the other holds what it held.
    For a day the function refused such a file by its link count; the review of
    28 November asked for this instead, and it is the stronger of the two,
    because nothing it does is a check that a write then relies on."""
    elsewhere = tmp_path / "elsewhere.json"
    elsewhere.write_text("the reader's own file\n", encoding="utf-8")
    os.link(elsewhere, rec / "linked.json")
    write_named(rec, "linked.json", "written here\n")
    assert elsewhere.read_text(encoding="utf-8") == "the reader's own file\n"
    assert (rec / "linked.json").read_text(encoding="utf-8") == "written here\n"
    assert elsewhere.stat().st_nlink == 1 and (rec / "linked.json").stat().st_nlink == 1
    assert elsewhere.stat().st_ino != (rec / "linked.json").stat().st_ino


def test_a_write_leaves_the_directory_with_the_names_it_had_and_the_mode_the_file_had(rec):
    before = sorted(os.listdir(rec))
    os.chmod(rec / "honest.json", 0o640)
    write_named(rec, "honest.json", '{"a": 2}\n')
    assert sorted(os.listdir(rec)) == before
    assert (rec / "honest.json").stat().st_mode & 0o7777 == 0o640


def test_a_write_that_does_not_finish_leaves_the_file_as_it_was_and_nothing_beside_it(rec, monkeypatch):
    """The data is in a file of its own until the last step, so a write that is
    stopped before it leaves the old bytes whole. Written in place, a stop
    half way left a ledger that was neither."""
    before = sorted(os.listdir(rec))

    def stopped(*args, **kwargs):
        raise OSError(5, "stopped before the name was moved")

    monkeypatch.setattr(os, "replace", stopped)
    with pytest.raises(OSError):
        write_named(rec, "honest.json", '{"a": 2}\n')
    assert read_named(rec, "honest.json") == b'{"a": 1}\n'
    assert sorted(os.listdir(rec)) == before


@pytest.mark.skipif(os.geteuid() == 0, reason="root creates a file in a directory whatever its mode")
def test_a_directory_this_writer_may_not_create_in_is_the_writers_limit(rec):
    os.chmod(rec, 0o555)
    try:
        with pytest.raises(ReaderDeclined) as e:
            write_named(rec, "honest.json", '{"a": 2}\n')
    finally:
        os.chmod(rec, 0o755)
    assert "permissions" in str(e.value)
    assert read_named(rec, "honest.json") == b'{"a": 1}\n'


def test_the_acceptance_manipulations_do_not_write_through_a_second_name(tmp_path):
    import shutil
    import subprocess

    run = tmp_path / "run"
    shutil.copytree(ROOT / "examples/acceptance/out/record", run)
    elsewhere = tmp_path / "elsewhere.jsonl"
    shutil.copy(run / "decisions.jsonl", elsewhere)
    before = elsewhere.read_bytes()
    (run / "decisions.jsonl").unlink()
    os.link(elsewhere, run / "decisions.jsonl")
    p = subprocess.run([sys.executable, "examples/acceptance/forge.py", "tamper-row", str(run), "1"],
                       cwd=ROOT, capture_output=True, text=True, timeout=60, input="")
    assert p.returncode == 0, (p.returncode, p.stdout, p.stderr[-300:])
    assert elsewhere.read_bytes() == before
    assert (run / "decisions.jsonl").read_bytes() != before        # the row was flipped, here
