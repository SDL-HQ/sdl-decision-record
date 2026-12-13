"""An engine name out of a results file is one path component of a form `run` writes.

`merge` takes result files a caller names, and each one states its own `engine`.
That string became the last component of a path under the evidence directory,
which `merge` reads, compares and writes. Nothing checked it, so a results file
whose `engine` is `../../somewhere` had the tool read and write there, with the
digest of whatever it found reported as an engine's conformance evidence.

The 84 committed evidence files are three forms -- `cedarpy-<version>`,
`cedar-lean-<12 hex>` and `opa-<version>`, measured 28 November 2026, 19 and 1
and 64 -- and each is the conformance decider's own `DECIDER_VERSION`. So the
prefix is the part to hold, and the tail is a version string, which may be
`unavailable` when the engine is not installed.

Why the prefixes are stated in the tools and checked here rather than asked of
the decider modules at run time: `merge` runs under a plain `python3` with
neither cedarpy, nor Lean, nor the `opa` binary present, where
`DECIDER_VERSION` is `<prefix>-unavailable`. Asking there would confirm the
prefix against a value produced by the same absence. Two values from different
inputs with a test comparing them is this repository's cross-check; one value
read twice is the shape it guards against.

Breaking this: drop the prefix check; allow a separator in the tail; move the
check below the first `ev.exists()`.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import cedar_engine_drift as CED  # noqa: E402
from tools import opa_engine_drift as OED  # noqa: E402

#: tool -> the decider module whose DECIDER_VERSION its `run` writes.
PRODUCERS = {
    "cedarpy-": "emitters.cedar_conformance",
    "cedar-lean-": "emitters.cedar_lean",
    "opa-": "emitters.opa_conformance",
}


@pytest.mark.parametrize("tool", [CED, OED])
def test_the_prefixes_are_the_ones_the_deciders_write(tool):
    """The cross-check. A decider renamed, or a fourth engine added, fails here
    rather than at a merge that writes a file no record can name."""
    import importlib

    for prefix in tool.ENGINE_PREFIXES:
        assert prefix in PRODUCERS, (tool.__name__, prefix)
        version = importlib.import_module(PRODUCERS[prefix]).DECIDER_VERSION
        assert version.rsplit("-", 1)[0] + "-" == prefix, (prefix, version)


@pytest.mark.parametrize("tool, name", [
    (CED, "cedarpy-4.8.7"), (CED, "cedarpy-unavailable"),
    (CED, "cedar-lean-0123456789ab"), (OED, "opa-1.2.3"),
    (OED, "opa-unavailable"),
])
def test_a_name_a_run_writes_is_taken(tool, name):
    assert tool.engine_name(name, "x.json") == name


@pytest.mark.parametrize("tool", [CED, OED])
@pytest.mark.parametrize("name", [
    "../../etc/passwd", "/etc/passwd", "cedarpy-../../x", "opa-../../x",
    "cedarpy-a/b", "opa-a/b", "cedarpy-..", "opa-..", "cedarpy-", "opa-",
    "", ".", "..", "cedarpy", "opa", "something-else-1.0",
])
def test_a_name_that_is_not_one_is_refused(tool, name):
    with pytest.raises(SystemExit) as e:
        tool.engine_name(name, "x.json")
    assert e.value.code == tool.REFUSED


@pytest.mark.parametrize("tool", [CED, OED])
@pytest.mark.parametrize("value", [None, 3, ["cedarpy-1.0"], {"x": 1}])
def test_a_name_that_is_not_a_string_is_refused(tool, value):
    """`str.startswith` on a list raises, and a dict reached `Path /` and became
    a TypeError inside pathlib. Neither is a statement about the file."""
    with pytest.raises(SystemExit) as e:
        tool.engine_name(value, "x.json")
    assert e.value.code == tool.REFUSED


#: A results file that is complete enough for `merge` to reach its write. The
#: `full_corpus` body is a committed evidence file, which is what `run` writes
#: and what `merge` reads back, so no field is invented.
COMPLETE = {
    "tools/cedar_engine_drift.py": ("examples/cedar/conformance", "cedarpy-"),
    "tools/opa_engine_drift.py": ("examples/opa/conformance", "opa-"),
}


def _results_file(tmp_path, script, engine):
    """A results file whose `engine` is a path, and whose body is real.

    The first version of this test used a three-field body. Removing the guard
    made `merge` raise a KeyError building its table, before any write, so the
    test's "nothing was written" assertion passed with the guard gone. That is
    the shape of defect this branch is about, found by removing the guard and
    reading what the tool actually printed.
    """
    folder, prefix = COMPLETE[script]
    sample = sorted((ROOT / folder).glob(prefix + "*.json"))[-1]
    body = json.loads(sample.read_text())
    one = {"exit": 0, "verdict": 1, "replay_state": "unknown", "replay_detail": "x"}
    forced = {"rows": 1, "rows_differ": 0, "flips": {}, "record_names": "x",
              "installed": "x", "first_difference": None, "would_fail_replay": False}
    results = tmp_path / "drift-x.json"
    results.write_text(json.dumps({
        "engine": engine, "full_corpus": body,
        "verifier_on_sample_record": one,
        "forced_recomputation_on_sample_record": forced}) + "\n")
    return results


@pytest.mark.parametrize("script", sorted(COMPLETE))
def test_merge_refuses_before_it_opens_or_writes_anything(tmp_path, script):
    """The measurement. The results file names an engine that is a path out of
    the evidence directory; the refusal is visible as the target's absence.

    Measured with the guard removed: the tool writes the file's own
    `full_corpus` at that path, which is how this was found."""
    target = tmp_path / "written-outside.json"
    up = "../" * 12 + str(target.relative_to(target.anchor))
    results = _results_file(tmp_path, script, up.removesuffix(".json"))
    out = subprocess.run([sys.executable, script, "merge", str(results)],
                         cwd=ROOT, capture_output=True, text=True, timeout=300)
    assert not target.exists(), "it wrote outside the evidence directory"
    assert out.returncode != 0, out.stdout
    assert "not a name this tool" in out.stderr, out.stderr


# A positive end-to-end case was written here and removed. Running `merge` from
# the repository root with a real engine name rewrites
# `examples/*/drt-results-by-engine.json`, which are tracked: it modified two
# committed files on its first run. `test_a_name_a_run_writes_is_taken` above
# covers the names a run writes, without a producer tool writing into the tree.
