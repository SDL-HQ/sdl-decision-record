"""Two reads: one for a name a record gives, one for a path the reader gives.

Four checks were applied in different combinations at every site that reads a
file a record names, and three adversarial passes found that class one site at a
time. These two functions are what every such read goes through now.

They differ in one thing, and it is the thing a single function got wrong: a
link. A link inside a record is the record choosing a file the reader did not
ask for; a link on the reader's own command line is the reader's own path. One
function with `O_NOFOLLOW` always on refuses both, which makes a statement about
a document that has nothing to do with it.

What each test holds, and what was measured to put it here:

- `O_NOFOLLOW` covers the final component only. With no root, a linked directory
  component was simply followed: a link named `sub_proc` pointing at
  `/proc/self` gave up 33,938 bytes of this process's environment. With a root,
  `inside` resolved the path and then opened it, which is a check followed by an
  open. `read_named` opens the root once and each component beneath it with
  `dir_fd`, so containment holds because no step can leave.
- `st_size` is not what a read returns. `/proc/self/status` reports 0 and hands
  over 1,413 bytes, and an ordinary file grew to 5,000 between the stat and the
  read, both under a limit of 10. The bound is applied to the bytes.
- `TimeoutError` is a subclass of `OSError`, so an alarm raised while open
  blocked was caught and re-raised as the document's defect, and the test for
  the non-blocking flag passed with the reader hung. The bound here raises
  something that is not an `OSError` for that reason.
- EACCES is the reader's permissions, not the record's doing. As an
  unprivileged user a directory that user cannot enter came back as
  `NotAFileOfItsOwn`, errno 13, which blames the record.
"""

from __future__ import annotations

import contextlib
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
    NotReadable,
    OutsideTheRoot,
    ReaderDeclined,
    digest_file,
    read_argument,
    read_jsonl,
    read_named,
)


class Blocked(Exception):
    """Deliberately not an `OSError`. `TimeoutError` is one, so an alarm raised
    while open blocked was swallowed by the code under test and the test
    passed."""


@contextlib.contextmanager
def bounded(secs=2):
    """Fails rather than hangs, and rather than aborting the run: `signal.alarm`
    with no handler terminates the process at exit 142 and pytest records
    nothing. Measured, by dropping O_NONBLOCK."""
    def ring(_sig, _frm):
        raise Blocked("the reader blocked; a guard that stops it is gone")
    old = signal.signal(signal.SIGALRM, ring)
    signal.alarm(secs)
    try:
        yield
    finally:
        signal.alarm(0)
        signal.signal(signal.SIGALRM, old)


@pytest.fixture
def rec(tmp_path):
    """A record directory, and the shapes a hostile one can carry."""
    rec = tmp_path / "rec"
    rec.mkdir()
    (rec / "honest.json").write_text('{"a": 1}\n', encoding="utf-8")
    (rec / "sub").mkdir()
    (rec / "sub" / "deep.json").write_text('{"b": 2}\n', encoding="utf-8")
    (tmp_path / "outside").mkdir()
    (tmp_path / "outside" / "private.txt").write_text("outside\n", encoding="utf-8")
    os.symlink(tmp_path / "outside", rec / "sub_out")
    os.symlink("/proc/self", rec / "sub_proc")
    os.symlink(rec / "honest.json", rec / "a_link")
    os.mkfifo(rec / "a_fifo")
    (rec / "big.json").write_text("z" * 200, encoding="utf-8")
    return rec


def test_a_name_inside_the_root_is_read(rec):
    assert read_named(rec, "honest.json") == b'{"a": 1}\n'
    assert read_named(rec, "sub/deep.json") == b'{"b": 2}\n'


def test_a_linked_directory_component_does_not_stay_inside(rec):
    """The escape O_NOFOLLOW does not close. The message has to say a link took
    the name out, which needs an lstat: O_NOFOLLOW with O_DIRECTORY reports
    ENOTDIR for a link, not ELOOP, so the errno alone says "not a directory"."""
    for name in ("sub_out/private.txt", "sub_proc/environ"):
        with pytest.raises(OutsideTheRoot) as e:
            read_named(rec, name)
        assert "through a link" in str(e.value), name


def test_a_link_as_the_final_component_is_not_a_file_of_its_own(rec):
    with pytest.raises(NotAFileOfItsOwn) as e:
        read_named(rec, "a_link")
    assert "is a symbolic link" in str(e.value)


def test_a_name_that_climbs_or_is_absolute_is_refused(rec):
    for name in ("../outside/private.txt", "/etc/hostname", "sub/../../outside/private.txt"):
        with pytest.raises(OutsideTheRoot):
            read_named(rec, name)


def test_a_fifo_is_refused_and_does_not_block(rec):
    with bounded(), pytest.raises(NotAFileOfItsOwn):
        read_named(rec, "a_fifo")


def test_a_device_is_refused_although_its_size_is_zero():
    """/dev/zero reports st_size 0, so it passed a byte bound and was read until
    the process was killed."""
    with pytest.raises(NotAFileOfItsOwn):
        read_argument("/dev/zero")


def test_the_bound_is_on_the_bytes_and_not_on_the_stated_size(rec, tmp_path):
    """Both measured at eee3ae4, when the bound compared st_size and the
    caller's read was unbounded."""
    with pytest.raises(LedgerTooLarge):
        read_named(rec, "big.json", limit=10)
    # /proc states 0 and hands over more than a kilobyte. That file is Linux's:
    # on a machine without it the read was "no such file" and this test failed
    # there, which is how a reader on macOS first met it (1 December 2026). The
    # statement does not need it. The file that grows, below, is the same case
    # made by hand: a size that is not what the read returns.
    if os.path.exists("/proc/self/status"):
        with pytest.raises(LedgerTooLarge):
            read_argument("/proc/self/status", limit=10)
    # and a file can grow between the stat and the read
    grows = tmp_path / "grows"
    grows.write_text("x" * 5, encoding="utf-8")
    assert read_argument(grows, limit=10) == b"x" * 5
    grows.write_text("y" * 5000, encoding="utf-8")
    with pytest.raises(LedgerTooLarge):
        read_argument(grows, limit=10)


def test_the_bound_is_not_a_document_defect(rec):
    """The class matters more than the refusal: a caller that catches
    `ValueError` to mean "the document is wrong" must not catch this."""
    with pytest.raises(LedgerTooLarge) as e:
        read_named(rec, "big.json", limit=10)
    assert isinstance(e.value, ReaderDeclined)
    assert not isinstance(e.value, ValueError), (
        "a reader's own budget is a statement about the reader")


def test_the_readers_own_link_is_the_readers_business(rec):
    """`read_argument` follows it. One function with O_NOFOLLOW always on
    refused a reader's own linked path as "a record's own file", which is a
    statement about a document that has nothing to do with it."""
    assert read_argument(rec / "a_link") == b'{"a": 1}\n'


def test_a_file_this_reader_may_not_open_is_the_readers_own_limit(tmp_path):
    """EACCES and EPERM are not about the path a record named. Skipped as root,
    which can open anything."""
    if os.geteuid() == 0:
        pytest.skip("running as root; EACCES cannot be provoked")
    shut = tmp_path / "shut"
    shut.write_text("x", encoding="utf-8")
    shut.chmod(0o000)
    with pytest.raises(NotReadable) as e:
        read_argument(shut)
    assert isinstance(e.value, ReaderDeclined)
    assert not isinstance(e.value, ValueError)


def test_the_two_readers_go_through_it(rec):
    """Not two copies of the checks."""
    with bounded():
        for bad in ("a_link", "a_fifo", "sub"):
            with pytest.raises(NotAFileOfItsOwn):
                read_jsonl(rec / bad, root=rec)
            with pytest.raises(NotAFileOfItsOwn):
                digest_file(rec / bad, root=rec)
    assert read_jsonl(rec / "honest.json", root=rec) == [(1, '{"a": 1}')]
    assert digest_file(rec / "honest.json", root=rec).startswith("sha256:")


def test_the_type_check_is_on_the_descriptor(rec):
    """What lstat-then-open could not promise: the file opened is the file
    checked, so replacing the name afterwards cannot change what was read.
    Containment is held by construction instead, not by this."""
    p = rec / "swapped.json"
    p.write_text('{"a": 1}\n', encoding="utf-8")
    raw = read_named(rec, "swapped.json")
    p.unlink()
    os.symlink("/etc/hostname", p)
    assert raw == b'{"a": 1}\n'
    with pytest.raises(NotAFileOfItsOwn):
        read_named(rec, "swapped.json")

def test_a_read_with_no_choice_refuses(rec):
    """There is no default. While the call sites were being converted, a root
    left unset took the file's own directory, which weakened nothing but is
    where a new site would quietly arrive with no containment. Every site has
    chosen now, so the default is gone and a choiceless call raises."""
    for reader in (read_jsonl, digest_file):
        with pytest.raises(TypeError) as e:
            reader(rec / "honest.json")
        assert "needs a choice" in str(e.value)
    # and both choices work
    assert read_jsonl(rec / "honest.json", root=rec) == [(1, '{"a": 1}')]
    assert read_jsonl(rec / "honest.json", argument=True) == [(1, '{"a": 1}')]


# --- no other read in the set ---------------------------------------------------
# The functions above were built and the sites moved onto them, and nothing then
# said a site could not move back or a new one arrive. The write side has had
# its walk since the day it was written; this is the same walk for reads. It
# was written on 28 November 2026 after three conformance deciders were found
# still joining a name from a record's policy to a root and reading there, in
# their constructors, beside the `read_named` call each had been given.

import ast  # noqa: E402

from tools.reader_run import reader_run_files  # noqa: E402

#: file -> (kind, sites). What the code does at each:
#:
#: the one place -- the opener, the component walk and the two entry points.
#: its own new directory -- a producer flushing the directory it created, or a
#:   decider reading back the files it wrote into its own temporary directory.
#: a producer's own corpus -- building a policy from the corpus the producer
#:   holds: `digest` and `corpus_policy`. The decider side of the same module
#:   reads through `dr.corpus.files_that_differ` and `read_named`.
#: this installation's code -- the installed gate package's own source files,
#:   digested to say which code decided.
#: its own log -- the attester continuing the log it keeps.
READS: dict[str, tuple[str, int]] = {
    "dr/canonical.py": ("the one place", 5),
    "dr/emit.py": ("its own new directory", 1),
    "emitters/opa.py": ("its own new directory", 1),
    "emitters/cedar_conformance.py": ("a producer's own corpus", 2),
    "emitters/opa_conformance.py": ("a producer's own corpus", 1),
    "emitters/sir.py": ("this installation's code", 1),
    "tools/arrive.py": ("its own log", 2),
}
READ_KINDS = {"the one place", "its own new directory", "a producer's own corpus",
              "this installation's code", "its own log"}
_WRITING_FLAGS = ("O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC", "O_APPEND")


def _read_sites(name: str) -> list[tuple[int, str]]:
    """Every `read_text`, `read_bytes` and reading `open` in a file. An `open`
    whose mode or flags write is the write walk's, in
    tests/test_one_write_for_a_file_beneath_a_named_directory.py."""
    found = []
    for n in ast.walk(ast.parse((ROOT / name).read_text(encoding="utf-8"))):
        if not isinstance(n, ast.Call):
            continue
        f = n.func
        attr = f.attr if isinstance(f, ast.Attribute) else (
            f.id if isinstance(f, ast.Name) else None)
        if attr in ("read_text", "read_bytes"):
            found.append((n.lineno, attr))
        elif attr == "open":
            mode = next((ast.unparse(a) for a in n.args[1:2]), None) or next(
                (ast.unparse(k.value) for k in n.keywords if k.arg in ("mode", "flags")), None)
            if ast.unparse(f).endswith("os.open") or (mode and "O_" in mode):
                writes = bool(mode) and any(flag in mode for flag in _WRITING_FLAGS)
            else:
                writes = bool(mode) and mode.startswith(("'", '"')) and any(c in mode for c in "wax")
            if not writes:
                found.append((n.lineno, "open " + (mode or "'r'")))
    return sorted(found)


def test_every_read_in_the_set_is_placed():
    """A new direct read fails here until somebody says which kind it is, and a
    read of a file a record names has no kind: it goes through `read_named`."""
    found = {name: _read_sites(name) for name in reader_run_files() if name.endswith(".py")}
    unplaced = {k: v for k, v in found.items() if v and k not in READS}
    assert not unplaced, (
        "a direct read in the reader-run set that nothing has placed. Route it "
        f"through dr.canonical.read_named or read_argument, or add it to READS with its kind: {unplaced}")
    gone = {k for k in READS if not found.get(k)}
    assert not gone, f"placed and no longer there; remove it: {sorted(gone)}"


@pytest.mark.parametrize("name", sorted(READS))
def test_each_placed_read_has_the_kind_and_the_count_it_was_placed_with(name):
    kind, count = READS[name]
    assert kind in READ_KINDS, (name, kind)
    assert len(_read_sites(name)) == count, (name, _read_sites(name))
