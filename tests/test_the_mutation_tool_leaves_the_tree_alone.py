"""The mutation tool never mutates the tree it is run in.

It did. Each mutation was applied to the source in place and put back in a
`finally`. A terminate signal runs no `finally`, and that is the signal a
stopped container or a timed-out job sends, so an interrupted run left the
verifier's source mutated in the working tree: the counts comparison in
`dr/verify.py` replaced by `if False:`, and nothing but `git status` to say
so. Ctrl-C happened to be safe, which is how it went unnoticed.

The tool is driven here over a small tree of its own, in a process that can
be signalled, so the test is about the tool and costs seconds.

Breaking this: apply a mutation under ROOT instead of under the copy.
"""

from __future__ import annotations

import json
import os
import shutil
import signal
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

if not shutil.which("git"):
    pytest.skip("no git", allow_module_level=True)

MODULE = "VALUE = 1\n"

# Passes on the tree as committed. Under the mutation it says it has started, does what the test asked of it
# through the environment, and fails.
INNER_TEST = '''import os, sys, time
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pkg.mod


def test_the_value():
    if pkg.mod.VALUE != 1:
        if os.environ.get("INNER_MARKER"):
            Path(os.environ["INNER_MARKER"]).write_text("the mutated suite is running")
        if os.environ.get("INNER_TOUCH"):
            with open(os.environ["INNER_TOUCH"], "a") as f:
                f.write("# edited while the mutations ran\\n")
        time.sleep(float(os.environ.get("INNER_SLEEP", "0")))
    assert pkg.mod.VALUE == 1


def test_something_the_mutation_does_not_reach():
    assert True
'''

DRIVER = '''import sys
from pathlib import Path
sys.path.insert(0, {tools!r})
import mutate
mutate.ROOT = Path({tree!r})
mutate.MEASURED = ("pkg/", "tests/")
mutate.LEFT_OUT = ()
mutate.MUTATIONS = [mutate.Mutation("X1", "pkg/mod.py", "VALUE = 1", "VALUE = 2", "the value is wrong")]
sys.argv = ["mutate.py"] + {argv!r}
raise SystemExit(mutate.main())
'''


def _git(tree: Path, *args: str) -> str:
    return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", *args], cwd=tree, capture_output=True, text=True, check=True).stdout


@pytest.fixture
def tree(tmp_path):
    t = tmp_path / "tree"
    (t / "pkg").mkdir(parents=True)
    (t / "tests").mkdir()
    (t / "pkg" / "__init__.py").write_text("")
    (t / "pkg" / "mod.py").write_text(MODULE)
    (t / "tests" / "test_inner.py").write_text(INNER_TEST)
    (t / ".gitignore").write_text("__pycache__/\n")
    _git(t, "init", "-q")
    _git(t, "add", "-A")
    _git(t, "commit", "-q", "-m", "a tree")
    return t


def _driver(tmp_path: Path, tree: Path, argv: list) -> Path:
    d = tmp_path / "driver.py"
    d.write_text(DRIVER.format(tools=str(ROOT / "tools"), tree=str(tree), argv=argv))
    return d


def _env(tmp_path: Path, **extra: str) -> dict:
    # The tool's copy goes under the test's own folder, so one left by the signal below is cleared with it.
    (tmp_path / "tmp").mkdir(exist_ok=True)
    return {**os.environ, "PYTHONDONTWRITEBYTECODE": "1", "TMPDIR": str(tmp_path / "tmp"), **extra}


def test_a_terminate_signal_mid_mutation_finds_the_tree_as_it_was(tmp_path, tree):
    marker = tmp_path / "started"
    p = subprocess.Popen([sys.executable, str(_driver(tmp_path, tree, ["--only", "X1"]))], env=_env(tmp_path, INNER_MARKER=str(marker), INNER_SLEEP="60"),
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, start_new_session=True)
    try:
        deadline = time.time() + 60
        while not marker.exists() and p.poll() is None and time.time() < deadline:
            time.sleep(0.05)
        assert marker.exists(), "the mutated suite never started: " + (p.communicate(timeout=5)[0] if p.poll() is not None else "still running")
        # The mutation is applied somewhere, since the inner test saw it. It is not applied here.
        assert (tree / "pkg" / "mod.py").read_text() == MODULE
        os.kill(p.pid, signal.SIGTERM)  # the tool alone, as a scheduler stops a job; its `finally` blocks do not run
        assert p.wait(timeout=30) == -signal.SIGTERM
        assert (tree / "pkg" / "mod.py").read_text() == MODULE
        assert _git(tree, "status", "--porcelain") == ""
        # What the signal does leave is the copy, in the temporary area, with the mutation still in it.
        left = list((tmp_path / "tmp").glob("mutate-*/tree/pkg/mod.py"))
        assert len(left) == 1 and left[0].read_text() == "VALUE = 2\n"
    finally:
        try:
            os.killpg(p.pid, signal.SIGKILL)  # the suite the tool had started
        except ProcessLookupError:
            pass


def test_a_whole_run_writes_the_table_and_nothing_else(tmp_path, tree):
    p = subprocess.run([sys.executable, str(_driver(tmp_path, tree, []))], env=_env(tmp_path), capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    assert _git(tree, "status", "--porcelain").split() == ["??", "tests/MUTATIONS.md"]
    table = (tree / "tests" / "MUTATIONS.md").read_text()
    row = next(line for line in table.splitlines() if line.startswith("| X1 "))
    assert [cell.strip(" `") for cell in row.strip("|").split("|")] == ["X1", "pkg/mod.py", "the value is wrong", "1", "test_the_value"]
    assert "1 of 1 caught, 0 uncaught" in table


def test_the_table_is_not_written_when_the_tree_changed_under_the_run(tmp_path, tree):
    p = subprocess.run([sys.executable, str(_driver(tmp_path, tree, []))], env=_env(tmp_path, INNER_TOUCH=str(tree / "pkg" / "mod.py")), capture_output=True, text=True)
    assert p.returncode != 0 and "changed while the mutations ran" in (p.stdout + p.stderr)
    assert not (tree / "tests" / "MUTATIONS.md").exists()


# --- the parallel path -------------------------------------------------------
#
# Everything above drives one mutation, which takes the sequential path. Under
# --jobs the rows are split across workers, so they are collected by mutation id
# and re-emitted in declaration order. Get that wrong and a row carries another
# mutation's failure count: published evidence, wrong, and nothing else in the
# suite looks at it.
#
# Three mutations, not two, and it matters. The split is round robin, so two
# rows across two workers shard as [[A1], [B2]] and flatten straight back into
# declaration order: a collection by position would have passed. Three shard as
# [[A1, C3], [B2]], which flattens to A1, C3, B2. Each breaks a different number
# of inner tests, so a row against the wrong mutation is visible in the figure
# rather than merely possible.
#
# Breaking this: collect the workers' rows by position rather than by id.

SHARDED_MODULE = "VALUE = 1\nOTHER = 2\nTHIRD = 3\n"

SHARDED_TEST = '''import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import pkg.mod


def test_the_value():
    assert pkg.mod.VALUE == 1


def test_the_value_again():
    assert pkg.mod.VALUE == 1


def test_the_other():
    assert pkg.mod.OTHER == 2


def test_the_third():
    assert pkg.mod.THIRD == 3


def test_the_third_again():
    assert pkg.mod.THIRD == 3


def test_the_third_once_more():
    assert pkg.mod.THIRD == 3
'''

SHARDED_DRIVER = '''import sys
from pathlib import Path
sys.path.insert(0, {tools!r})
import mutate
mutate.ROOT = Path({tree!r})
mutate.MEASURED = ("pkg/", "tests/")
mutate.LEFT_OUT = ()
mutate.MUTATIONS = [
    mutate.Mutation("A1", "pkg/mod.py", "VALUE = 1", "VALUE = 9", "the value is wrong"),
    mutate.Mutation("B2", "pkg/mod.py", "OTHER = 2", "OTHER = 9", "the other is wrong"),
    mutate.Mutation("C3", "pkg/mod.py", "THIRD = 3", "THIRD = 9", "the third is wrong"),
]
sys.argv = ["mutate.py", "--jobs", "2"]
raise SystemExit(mutate.main())
'''


@pytest.fixture
def sharded_tree(tmp_path):
    t = tmp_path / "tree"
    (t / "pkg").mkdir(parents=True)
    (t / "tests").mkdir()
    (t / "pkg" / "__init__.py").write_text("")
    (t / "pkg" / "mod.py").write_text(SHARDED_MODULE)
    (t / "tests" / "test_inner.py").write_text(SHARDED_TEST)
    (t / ".gitignore").write_text("__pycache__/\n")
    _git(t, "init", "-q")
    _git(t, "add", "-A")
    _git(t, "commit", "-q", "-m", "a tree")
    return t


def _sharded_run(tmp_path: Path, tree: Path):
    d = tmp_path / "driver.py"
    d.write_text(SHARDED_DRIVER.format(tools=str(ROOT / "tools"), tree=str(tree)))
    p = subprocess.run([sys.executable, str(d)], env=_env(tmp_path), capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    return (tree / "tests" / "MUTATIONS.md").read_text()


def _row(table: str, mid: str) -> list:
    line = next(l for l in table.splitlines() if l.startswith(f"| {mid} "))
    return [cell.strip(" `") for cell in line.strip("|").split("|")]


def test_each_workers_rows_come_back_against_their_own_mutation(tmp_path, sharded_tree):
    table = _sharded_run(tmp_path, sharded_tree)
    assert _row(table, "A1")[0:4] == ["A1", "pkg/mod.py", "the value is wrong", "2"]
    assert _row(table, "B2")[0:4] == ["B2", "pkg/mod.py", "the other is wrong", "1"]
    assert _row(table, "C3")[0:4] == ["C3", "pkg/mod.py", "the third is wrong", "3"]
    # And in declaration order, not the order the shards flatten into.
    assert [l.split("|")[1].strip() for l in table.splitlines()
            if l.startswith("| A1 ") or l.startswith("| B2 ") or l.startswith("| C3 ")] == ["A1", "B2", "C3"]
    assert "3 of 3 caught, 0 uncaught" in table


def test_the_tree_is_untouched_by_a_sharded_run(tmp_path, sharded_tree):
    _sharded_run(tmp_path, sharded_tree)
    assert (sharded_tree / "pkg" / "mod.py").read_text() == SHARDED_MODULE
    assert _git(sharded_tree, "status", "--porcelain").split() == ["??", "tests/MUTATIONS.md"]


# --- a run split across machines ----------------------------------------------
#
# One run is a suite run per row, and the machine CI gives this repository has
# two cores: the first run of the table there was stopped at its two hour limit
# with 41 of 116 rows done. So a run can be split, each part run on a machine of
# its own with --shard K/N, and the table written from the parts with
# --assemble. The table is published evidence, and what makes one put together
# from parts acceptable is that it is the table one run would have written and
# that nothing short of all the parts, of this tree, can produce one.
#
# Breaking this: write the table from whatever results are in the folder; take
# the baseline from the first part without comparing the others; skip the
# comparison of the parts' digest with the tree in hand.

def _mutate(tmp_path: Path, tree: Path, *argv: str):
    d = tmp_path / "driver.py"
    d.write_text(SHARDED_DRIVER.format(tools=str(ROOT / "tools"), tree=str(tree))
                 .replace('sys.argv = ["mutate.py", "--jobs", "2"]', f"sys.argv = {['mutate.py', *argv]!r}"))
    return subprocess.run([sys.executable, str(d)], env=_env(tmp_path), capture_output=True, text=True)


def _the_parts(tmp_path, sharded_tree):
    """The results of both halves of a split of two, in a folder outside the
    tree. Called from the tests and not a fixture: it runs the tool under test."""
    folder = tmp_path / "parts"
    folder.mkdir()
    for k in (1, 2):
        p = _mutate(tmp_path, sharded_tree, "--shard", f"{k}/2", "--results", str(folder / f"shard-{k}.json"))
        assert p.returncode == 0, p.stdout + p.stderr
    assert not (sharded_tree / "tests" / "MUTATIONS.md").exists(), "a shard wrote the table"
    return folder


def test_the_parts_of_a_split_run_make_the_table_one_run_writes(tmp_path, sharded_tree):
    parts = _the_parts(tmp_path, sharded_tree)
    p = _mutate(tmp_path, sharded_tree, "--assemble", str(parts))
    assert p.returncode == 0, p.stdout + p.stderr
    table = sharded_tree / "tests" / "MUTATIONS.md"
    from_parts = table.read_text()
    table.unlink()
    assert _sharded_run(tmp_path, sharded_tree) == from_parts
    rows = {r["id"] for k in (1, 2) for r in json.loads((parts / f"shard-{k}.json").read_text())["rows"]}
    assert rows == {"A1", "B2", "C3"}


def _damaged(parts: Path, how: str) -> None:
    one, two = parts / "shard-1.json", parts / "shard-2.json"
    if how == "a shard is missing":
        two.unlink()
    elif how == "a shard is there twice":
        (parts / "again.json").write_text(one.read_text())
    elif how == "a shard is of another tree":
        d = json.loads(two.read_text())
        d["digest"] = "sha256:" + "0" * 64
        two.write_text(json.dumps(d))
    elif how == "a row is missing":
        d = json.loads(one.read_text())
        d["rows"] = d["rows"][1:]
        one.write_text(json.dumps(d))
    elif how == "a row is one this tree does not declare":
        d = json.loads(one.read_text())
        d["rows"][0]["id"] = "Z9"
        one.write_text(json.dumps(d))
    elif how == "the shards measured two environments":
        d = json.loads(two.read_text())
        d["baseline"]["passed"] += 1
        two.write_text(json.dumps(d))
    else:
        raise AssertionError(how)


@pytest.mark.parametrize("how, says", [
    ("a shard is missing", "needs shards 1 to 2 once each"),
    ("a shard is there twice", "needs shards 1 to 2 once each"),
    ("a shard is of another tree", "not the one in hand"),
    ("a row is missing", "missing ['A1']"),
    ("a row is one this tree does not declare", "not declared here ['Z9']"),
    ("the shards measured two environments", "did not measure one environment"),
])
def test_parts_that_are_not_one_whole_run_of_this_tree_write_no_table(tmp_path, sharded_tree, how, says):
    parts = _the_parts(tmp_path, sharded_tree)
    _damaged(parts, how)
    p = _mutate(tmp_path, sharded_tree, "--assemble", str(parts))
    assert p.returncode != 0 and says in p.stdout + p.stderr, p.stdout + p.stderr
    assert "nothing was written" in p.stdout + p.stderr
    assert not (sharded_tree / "tests" / "MUTATIONS.md").exists()


def test_a_tree_that_changed_since_the_parts_were_measured_gets_no_table(tmp_path, sharded_tree):
    parts = _the_parts(tmp_path, sharded_tree)
    (sharded_tree / "pkg" / "mod.py").write_text(SHARDED_MODULE + "FOURTH = 4\n")
    _git(sharded_tree, "add", "-A")
    p = _mutate(tmp_path, sharded_tree, "--assemble", str(parts))
    assert p.returncode != 0 and "not the one in hand" in p.stdout + p.stderr, p.stdout + p.stderr
    assert not (sharded_tree / "tests" / "MUTATIONS.md").exists()


# --- a row is measured over the tree, not over what the row before it left -----
#
# A worker has one copy of the tree for its rows and put back only the file it
# had mutated. A test can write into the tree when the code it guards is
# broken. Measured on 30 November 2026 on this repository's own rows: with the
# engine-name check of either drift tool removed, a test rewrote that tool's
# committed results under examples/, and with that file left as it was the
# unmutated suite had two failures for one tool and three for the other. Every
# row the same worker measured afterwards would have carried them: its count
# too high, and a row that nothing catches written down as caught.
#
# So the tool compares the copy's files after every row, and a copy that is not
# as it was copied is thrown away. Here the first row's run rewrites a
# committed file that a second test reads, and the second row is one nothing
# catches.
#
# Breaking this: in `run_shard`, keep the copy whatever the comparison finds.

LEAVING_MODULE = "VALUE = 1\nOTHER = 2\n"

LEAVING_TEST = '''import sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from pkg import mod

FIGURE = Path(__file__).resolve().parents[1] / "data" / "figure.txt"


def test_a_the_value_and_a_committed_file_it_rewrites_when_the_value_is_wrong():
    if mod.VALUE != 1:
        FIGURE.write_text("9\\n")
    assert mod.VALUE == 1


def test_b_the_committed_figure_is_the_one_committed():
    assert FIGURE.read_text() == "1\\n"


def test_c_something_no_mutation_reaches():
    assert True
'''

LEAVING_DRIVER = '''import sys
from pathlib import Path
sys.path.insert(0, {tools!r})
import mutate
mutate.ROOT = Path({tree!r})
mutate.MEASURED = ("pkg/", "tests/")
mutate.LEFT_OUT = ()
mutate.MUTATIONS = [
    mutate.Mutation("A1", "pkg/mod.py", "VALUE = 1", "VALUE = 9", "the value is wrong"),
    mutate.Mutation("B2", "pkg/mod.py", "OTHER = 2", "OTHER = 9", "the other is wrong, and no test reads it"),
]
sys.argv = ["mutate.py"]
raise SystemExit(mutate.main())
'''


def test_a_row_is_not_measured_over_what_the_row_before_it_left_in_the_copy(tmp_path):
    t = tmp_path / "tree"
    for folder in ("pkg", "tests", "data"):
        (t / folder).mkdir(parents=True)
    (t / "pkg" / "__init__.py").write_text("")
    (t / "pkg" / "mod.py").write_text(LEAVING_MODULE)
    (t / "data" / "figure.txt").write_text("1\n")
    (t / "tests" / "test_inner.py").write_text(LEAVING_TEST)
    (t / ".gitignore").write_text("__pycache__/\n")
    _git(t, "init", "-q")
    _git(t, "add", "-A")
    _git(t, "commit", "-q", "-m", "a tree")

    d = tmp_path / "driver.py"
    d.write_text(LEAVING_DRIVER.format(tools=str(ROOT / "tools"), tree=str(t)))
    p = subprocess.run([sys.executable, str(d)], env=_env(tmp_path), capture_output=True, text=True)
    assert p.returncode == 0, p.stdout + p.stderr
    table = (t / "tests" / "MUTATIONS.md").read_text()

    # The first row is caught twice over: by its own test, and by the test that
    # reads the file its own test rewrote. Both are that row's.
    assert _row(table, "A1")[3] == "2", _row(table, "A1")
    # The second is caught by nothing. Over the copy the first row left, the
    # test that reads the file fails and the row reads "1".
    assert _row(table, "B2")[3] == "0", _row(table, "B2")
    assert "1 of 2 caught, 1 uncaught (B2)" in table, table
    # And the run says which row left what, once.
    said = [l for l in p.stdout.splitlines() if "left the copy of the tree changed" in l]
    assert len(said) == 1 and said[0].startswith("A1: ") and "(data/figure.txt)" in said[0], p.stdout
    # The tree in hand is as it was, as for every other run.
    assert (t / "data" / "figure.txt").read_text() == "1\n"
    assert _git(t, "status", "--porcelain").split() == ["??", "tests/MUTATIONS.md"]
