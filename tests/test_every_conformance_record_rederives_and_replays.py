"""Every committed conformance record both re-derives and replays.

A conformance record names its corpus root, and four places resolved that name
with nothing comparing them. They disagreed: `tools/rederive.py` admitted only
the two environment variables, so
`tools/rederive.py examples/cedar/out/conformance-handwritten` exited 2 on a
record this repository ships while `dr.verify --replay` reported ESTABLISHED
over the same record at exit 0. One record, two tools, opposite answers, which
is the defect class this repository is organised around, appearing inside the
fix for it.

`dr/corpus.py` is the one lookup now. This holds the two tools to the same
answer for every record, so a change to the table cannot move one without the
other.

The root name is never used as a path: the record supplies a name from a fixed
set and the reader's code supplies the location. The vendored name resolves from
the module's own location rather than the working directory.

Breaking this: give `rederive` its own list of names again; make the vendored
name resolve relative to the working directory; drop a name from the table.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dr import corpus  # noqa: E402

#: run directory -> (replay module, whether rederive drives it)
#:
#: rederive drives Cedar engines only, which is its own statement and not a
#: corpus-root matter: the OPA record is expected to refuse at exit 2 with that
#: reason, and the test holds the reason rather than only the code.
RECORDS = {
    "examples/cedar/out/conformance-handwritten": ("emitters.cedar_conformance", True),
    "examples/cedar/out/conformance-drt-sample": ("emitters.cedar_conformance", True),
    "examples/opa/out/conformance-sample": ("emitters.opa_conformance", False),
}


def _run(args):
    return subprocess.run([sys.executable, *args], cwd=ROOT, capture_output=True, text=True)


def _needs(run: str):
    """Skip when the corpus this record names is not in hand, rather than
    reporting a reader's missing corpus as the record's defect."""
    policy = json.loads((ROOT / run / "policy.json").read_text(encoding="utf-8"))
    allowed = (corpus.CEDAR_NAMES if policy.get("corpus") == "cedar-integration-tests"
               else corpus.OPA_NAMES)
    root, why = corpus.resolve(policy.get("root", ""), allowed)
    if root is None:
        pytest.skip(f"the corpus this record names is not in hand: {why}")


def _needs_the_engine(run: str):
    """Skip when the engine this record's decider drives is not installed.

    The vendored corpus is always in hand, so `_needs` alone stopped skipping
    `conformance-handwritten` once its root resolved by name, and where only a
    reader's two packages are installed the replay then reported
    `cedar-conformance@cedarpy-unavailable` against the record's version and
    this test failed. A missing engine is the reader's, not the record's."""
    import importlib

    module, _ = RECORDS[run]
    if importlib.import_module(module).DECIDER_VERSION.endswith("-unavailable"):
        pytest.skip(f"{module} has no engine here")


@pytest.mark.parametrize("run", sorted(RECORDS))
def test_it_replays(run):
    _needs(run)
    _needs_the_engine(run)
    module, _ = RECORDS[run]
    p = _run(["-m", "dr.verify", run, "--registry", "examples/keys/registry.json",
              "--replay", module])
    assert p.returncode == 0, p.stdout + p.stderr
    assert "VERDICT: ESTABLISHED" in p.stdout, p.stdout


@pytest.mark.parametrize("run", sorted(RECORDS))
def test_it_rederives_or_says_why(run):
    _needs(run)
    _, driven = RECORDS[run]
    if driven:
        _needs_the_engine(run)
    p = _run(["tools/rederive.py", run])
    if driven:
        assert p.returncode == 0, p.stdout + p.stderr
        assert "input digests all match       True" in p.stdout, p.stdout
    else:
        assert p.returncode == 2, p.stdout + p.stderr
        assert "drives Cedar engines only" in p.stdout, p.stdout


RESOLVERS = ("tools/rederive.py", "emitters/cedar_conformance.py",
             "emitters/opa_conformance.py", "emitters/cedar_lean.py")


@pytest.mark.parametrize("name", RESOLVERS)
def test_each_resolver_uses_the_one_table(name):
    """Not that they agree today, which the two tests above hold, but that none
    carries its own list of names to drift from.

    The sources are read rather than imported: importing `tools.rederive`
    installs its guard against the producer's decision code, which then refuses
    `emitters.cedar_conformance`, so a test that imported both tripped the
    guard rather than testing anything."""
    src = (ROOT / name).read_text(encoding="utf-8")
    assert "corpus as _corpus" in src, f"{name} does not use dr/corpus.py"
    assert "os.environ.get(root[1:]" not in src, (
        f"{name} resolves a corpus root itself; dr/corpus.py is the lookup")
    assert "CORPUS_ROOT_VARIABLES" not in src.replace("CORPUS_ROOT_VARIABLE =", ""), (
        f"{name} carries its own list of root names")


def test_the_vendored_name_does_not_depend_on_the_working_directory(tmp_path):
    """It is computed from the module's own location. Resolved from another
    directory it must give the same answer, or the same record would re-derive
    differently depending on where the reader stood."""
    here = os.getcwd()
    try:
        first, _ = corpus.resolve(corpus.VENDORED_CEDAR, corpus.CEDAR_NAMES)
        os.chdir(tmp_path)
        second, _ = corpus.resolve(corpus.VENDORED_CEDAR, corpus.CEDAR_NAMES)
    finally:
        os.chdir(here)
    assert first == second and first is not None


def test_a_name_outside_the_table_is_refused(monkeypatch):
    for bad in ("/etc", "../secrets", "$HOME", "", None, "vendor/../etc"):
        root, why = corpus.resolve(bad, corpus.CEDAR_NAMES)
        assert root is None, bad
        assert why
    # and the refusal never prints the value of an environment variable.
    # monkeypatch, not os.environ: the first version set the variable and popped
    # it in a finally, which deleted the real value for every later test in the
    # same run, and made test_rederive's recapture fail on run order alone.
    monkeypatch.setenv("CEDAR_DRT_ROOT", "/a/secret/place")
    _, why = corpus.resolve("$OPA_TESTDATA_ROOT", corpus.CEDAR_NAMES)
    assert "/a/secret/place" not in why

@pytest.mark.parametrize("stated,root", [
    ("opa-test-cases", "vendor/cedar-integration-tests"),
    ("opa-test-cases", "$CEDAR_DRT_ROOT"),
    ("cedar-integration-tests", "$OPA_TESTDATA_ROOT"),
])
def test_the_names_allowed_are_the_ones_that_corpus_uses(stated, root, tmp_path):
    """Which names are allowed is chosen by the corpus the policy names, not by
    the union of both sets. Under the union an OPA record would be read beneath
    a Cedar root and the other way about, and the digests would then be checked
    against the wrong corpus entirely."""
    allowed = corpus.NAMES_BY_CORPUS[stated]
    got, why = corpus.resolve(root, allowed)
    assert got is None, (stated, root)
    assert "this corpus is read under" in why, why

    # and through rederive, which is where the choice is made from the policy
    out = subprocess.run(
        [sys.executable, "-c",
         "import json, sys; sys.path.insert(0, '.');\n"
         "import tools.rederive as R;\n"
         f"root, why = R._resolve_corpus({{'corpus': {stated!r}, 'root': {root!r}, 'files': {{}}}});\n"
         "print(json.dumps({'root': None if root is None else str(root), 'why': why}))"],
        cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    res = json.loads(out.stdout)
    assert res["root"] is None, res


def test_an_unrecognised_corpus_is_refused_rather_than_given_a_set(tmp_path):
    """A policy with no corpus key, or one this tool does not read, has no set of
    allowed names. The first version fell through to the OPA names, so such a
    policy was refused with a message naming a corpus it had never mentioned."""
    assert corpus.NAMES_BY_CORPUS.get(None) is None
    assert corpus.NAMES_BY_CORPUS.get("something-else") is None
    out = subprocess.run(
        [sys.executable, "-c",
         "import json, sys; sys.path.insert(0, '.');\n"
         "import tools.rederive as R;\n"
         "root, why = R._resolve_corpus({'root': '$CEDAR_DRT_ROOT', 'files': {}});\n"
         "print(json.dumps({'root': None if root is None else str(root), 'why': why}))"],
        cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 0, out.stderr
    res = json.loads(out.stdout)
    assert res["root"] is None and "not one this tool reads" in res["why"], res

