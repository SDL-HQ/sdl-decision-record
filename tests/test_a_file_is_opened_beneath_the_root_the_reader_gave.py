"""Which directory every open starts from, watched while the tools run.

A file a record names is opened beneath a directory the reader gave: the
record's, the prior record's, or a corpus root the table resolved. The root is
opened once and every component of the name is opened relative to it with no
link followed, so the name cannot leave. That holds only when the root handed
to the reader is the one the reader gave. Hand it a directory worked out from
the name instead, and the reader contains the last component inside whatever
directory the rest of the name led to.

Two tests read the source for this: one finds every read in the tools a reader
runs and one finds every write, and both fail on a call that is not the shared
function. They cannot see which root a call is given. Review of 28 November
2026, on 6e2a47b, found two calls that passed them:

- `tools/rederive.py` checked that a corpus file's resolved path was inside the
  corpus root and then read it with `read_named(path.parent, path.name)`. For
  a file one directory down, the root opened was that directory.
- `tools/verify_arrival.py` read the record's own `arrivals.jsonl` as a path
  the reader had been given, which follows a link, after `retained` had read
  the same name beneath the record's directory.

So this test does not read the source. It replaces `os.open` and the built-in
`open` while each tool runs, and holds what was opened to three statements:

1. a directory opened by path is one of the roots the reader gave, exactly:
   not a directory beneath one;
2. a file opened by path is one the reader named on the command line;
3. nothing beneath a root is opened by the built-in `open`.

Everything else is opened relative to a descriptor, which is the containment.

Breaking this: in `tools/rederive.py` read a corpus file with
`read_named((rp / f).parent, (rp / f).name)`; in `tools/verify_arrival.py`
load the retained arrivals with `arrive.load(directory / arrive.ARRIVALS_FILE)`.
"""

from __future__ import annotations

import builtins
import hashlib
import io
import json
import os
import pathlib
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import dr.corpus as corpus  # noqa: E402
from test_every_read_declined_in_turn import RUNS, the_world  # noqa: E402  -- the records, and the two full runs


def _watching(monkeypatch):
    """Record every open made by path: ("directory" | "file" | "built-in", path)."""
    seen = []
    os_open, builtin_open = os.open, builtins.open

    def opened(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is None:
            seen.append(("directory" if flags & os.O_DIRECTORY else "file", Path(os.fsdecode(path)).resolve()))
        return os_open(path, flags, mode, dir_fd=dir_fd)

    def built_in(file, *args, **kwargs):
        if not isinstance(file, int):               # a descriptor was opened by one of the two above
            seen.append(("built-in", Path(os.fsdecode(file)).resolve()))
        return builtin_open(file, *args, **kwargs)

    monkeypatch.setattr(os, "open", opened)
    monkeypatch.setattr(builtins, "open", built_in)
    monkeypatch.setattr(io, "open", built_in)
    # Python 3.10's pathlib keeps its own name for the built-in open, taken when
    # the module was loaded, so a `Path.read_bytes()` there went past the two
    # replacements above and the control at the foot of this file counted two
    # opens where there were three. From 3.11 pathlib looks `io.open` up when
    # it is called.
    if hasattr(pathlib, "_NormalAccessor"):
        monkeypatch.setattr(pathlib._NormalAccessor, "open", staticmethod(built_in))
    return seen


def _held(seen, roots, named):
    """The opens that break one of the three statements, as lines to read."""
    roots = {Path(r).resolve() for r in roots}
    named = {Path(n).resolve() for n in named}

    def beneath_a_root(p):
        return any(r == p or r in p.parents for r in roots)

    wrong = []
    for how, path in seen:
        if how == "directory" and path not in roots:
            wrong.append(f"a directory opened by path that is not a root the reader gave: {path}")
        elif how == "file" and path not in named:
            wrong.append(f"a file opened by path that the reader did not name: {path}")
        elif how == "built-in" and beneath_a_root(path):
            wrong.append(f"a file beneath a root opened by the built-in open: {path}")
    return wrong


@pytest.mark.parametrize("name", sorted(RUNS))
def test_a_full_verification_opens_only_the_roots_and_the_files_the_reader_named(tmp_path_factory, monkeypatch, name):
    world = the_world(tmp_path_factory)
    roots = [world["second"], world["first"]]
    named = [world[k] for k in ("producer", "decider", "customer", "auditor", "statement", "log")]
    named += world["receipts"] + [world["first"] / "record.json"]       # --prior is a path the reader names
    with monkeypatch.context() as mp:
        seen = _watching(mp)
        report = RUNS[name](world)
    assert report.verdict == 0
    directories = [p for how, p in seen if how == "directory"]
    assert len(directories) >= 10, directories       # the premise: the opens were seen at all
    assert not _held(seen, roots, named), "\n".join(_held(seen, roots, named))


def _forge():
    import importlib.util

    spec = importlib.util.spec_from_file_location("forge_under_watch", ROOT / "examples" / "acceptance" / "forge.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_the_smaller_tools_read_and_write_beneath_the_directory_they_were_given(tmp_path_factory, tmp_path, monkeypatch):
    """The tools that take a record's directory and are not a verifier: the
    reader `rederive` uses for a record's own files, the encoding check, and
    the script that edits a record for the acceptance run, which writes."""
    import shutil

    import tools.check_canonical_identity as identity
    import tools.record_files as record_files

    world = the_world(tmp_path_factory)
    run = tmp_path / "run"
    shutil.copytree(world["second"], run)
    forge = _forge()
    with monkeypatch.context() as mp:
        seen = _watching(mp)
        record_files.the_records_own(run)
        identity.main(["check_canonical_identity.py", str(run)])
        forge.main(["tamper-row", str(run), "1"])
        forge.main(["forge-attestation", str(run), "1"])
        forge.main(["drop-attestations", str(run), "2"])
        forge.main(["resign", str(run), str(world["producer_key"])])
    assert sum(how == "directory" for how, _ in seen) >= 12, seen
    wrong = _held(seen, [run], [world["producer_key"]])
    assert not wrong, "\n".join(wrong)


def _a_corpus(tmp_path):
    """A corpus with one file at its top and one two directories down."""
    files = {}
    for rel in ("top.json", "sub/deeper/case.json"):
        (tmp_path / rel).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / rel).write_text('{"requests": []}')
        files[rel] = "sha256:" + hashlib.sha256((tmp_path / rel).read_bytes()).hexdigest()
    return files


#: `tools.rederive` is driven in a process of its own: importing it installs a
#: finder that refuses `emitters.*` for the life of the process (see
#: tests/test_rederive.py). So the watch is set up there, by the same three
#: replacements `_watching` makes, and what it saw comes back to be held here.
RESOLVE_UNDER_WATCH = """
import builtins, io, json, os, pathlib, sys
from pathlib import Path
sys.path.insert(0, '.')
import tools.rederive as R
seen = []
os_open, builtin_open = os.open, builtins.open
def opened(path, flags, mode=0o777, *, dir_fd=None):
    if dir_fd is None:
        seen.append(("directory" if flags & os.O_DIRECTORY else "file", str(Path(os.fsdecode(path)).resolve())))
    return os_open(path, flags, mode, dir_fd=dir_fd)
def built_in(file, *args, **kwargs):
    if not isinstance(file, int):
        seen.append(("built-in", str(Path(os.fsdecode(file)).resolve())))
    return builtin_open(file, *args, **kwargs)
os.open = opened; builtins.open = io.open = built_in
if hasattr(pathlib, "_NormalAccessor"):      # Python 3.10: see _watching
    pathlib._NormalAccessor.open = staticmethod(built_in)
root, why = R._resolve_corpus(json.loads(sys.argv[1]))
os.open = os_open; builtins.open = io.open = builtin_open
print(json.dumps({"root": None if root is None else str(root), "why": why, "seen": seen}))
"""


def test_rederivation_opens_a_corpus_file_beneath_the_corpus_root(tmp_path):
    files = _a_corpus(tmp_path)
    policy = {"corpus": "cedar-integration-tests", "root": "$CEDAR_DRT_ROOT", "files": files}
    p = subprocess.run([sys.executable, "-c", RESOLVE_UNDER_WATCH, json.dumps(policy)], cwd=ROOT, capture_output=True,
                       text=True, env={"PATH": "/usr/bin:/bin", "CEDAR_DRT_ROOT": str(tmp_path)})
    assert p.returncode == 0, p.stderr
    out = json.loads(p.stdout)
    seen = [(how, Path(path)) for how, path in out["seen"]]
    assert out["root"] == str(tmp_path) and "all 2 named file digests match" in out["why"], out
    assert [how for how, _ in seen] == ["directory", "directory"], seen
    assert not _held(seen, [tmp_path], []), "\n".join(_held(seen, [tmp_path], []))


def test_the_shared_corpus_check_opens_beneath_the_root_it_is_given(tmp_path, monkeypatch):
    """The function the three deciders and `rederive` now share, held directly,
    so the statement does not depend on an engine being installed."""
    files = _a_corpus(tmp_path)
    with monkeypatch.context() as mp:
        seen = _watching(mp)
        assert corpus.files_that_differ(tmp_path, files) == []
    assert seen == [("directory", tmp_path.resolve())] * 2, seen


def test_the_watch_sees_a_root_below_the_one_given(tmp_path, monkeypatch):
    """The control. Each of the two calls the review found, made here by hand,
    is reported; a test that watched nothing would pass everything above."""
    from dr.canonical import read_argument, read_named

    files = _a_corpus(tmp_path)
    with monkeypatch.context() as mp:
        seen = _watching(mp)
        for rel in files:
            path = tmp_path / rel
            read_named(path.parent, path.name)
        read_argument(tmp_path / "top.json")
        (tmp_path / "top.json").read_bytes()
    wrong = _held(seen, [tmp_path], [])
    assert len(wrong) == 3, wrong
    assert sum("not a root the reader gave" in w for w in wrong) == 1      # sub/deeper; top.json's parent is the root
    assert sum("did not name" in w for w in wrong) == 1
    assert sum("built-in open" in w for w in wrong) == 1
