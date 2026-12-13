"""A script that takes a path from its command line and reads under it is in the
reader-run set, in the second-implementer kit, unexported, or a named entry here.

Why a syntax-tree walk and not a list. The set was wrong twice by being a list:
`tools/record_files.py` was read by `rederive` and absent from the digest, and
`tools/corpus_coverage.py` was absent while an erratum described what it says of
a record. Both were found by reading code, which is the method that had already
missed them. This walks every exported script instead, so a new one that takes a
run directory fails until somebody places it.

What the walk looks for. A name that carries a value the caller supplied --
from `sys.argv` or from `parse_args`, propagated through assignments, through
loop targets, and into the parameters of functions called with such a value --
reaching a read. Reads only; a write into a directory the caller named is what
a producer does to its own output.

How the propagation was arrived at, because three versions of it were wrong in
ways reading would not have shown:

- matching a literal record filename joined to a non-constant name missed
  `tools/check_canonical_identity.py`, which walks `root.rglob("*")` and reads
  every JSON under a caller-named root without naming a record file;
- propagating without loop targets missed
  `experiments/evidence_classes/score.py`, whose path is bound by
  `for p in sorted(a.files)`;
- `main(sys.argv)` passes an attribute rather than a name, so the parameter of
  `main` never became caller-supplied and `examples/acceptance/forge.py` and
  `tools/check_canonical_identity.py` both went unflagged.

Each of those is a fixture below.

**A path-rule exclusion does not pass this test.** Being excluded from the set
is what the unclassified check holds; if it also satisfied this one, a reader
tool could be added and hand-excluded, which is the hole that was found. An
entry is a file somebody decided about, with what the code does and how many
sites it has, so that the decision cannot drift silently.

Breaking this: drop the loop-target propagation; drop the `sys.argv` attribute
case; move an entry into the set; change a file so an entry's site count moves.
"""

from __future__ import annotations

import ast
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.reader_run import (  # noqa: E402
    DOES_NOT_EXPORT,
    SECOND_IMPLEMENTER_KIT,
    reader_run_files,
    tracked_scripts,
)

# Reads only. `glob`, `rglob` and `iterdir` are here because walking a
# caller-named directory and reading what is in it is the same exposure as
# naming one file in it.
READS = {"read_text", "read_bytes", "load", "iterdir", "glob", "rglob"}

#: file -> (kind, sites). A flagged file passes only by being in the set, in the
#: kit, unexported, or here. Kinds, with what the code does:
#:
#: fetch destination -- reads at the destination only to compare with a digest
#:   held here. Not always a file it just downloaded: an existing checkout is
#:   read as it stands.
#: own output -- reads a file the tool itself wrote.
#: producer input -- reads material named on the command line to derive what
#:   this repository commits.
#: no path -- the flag is a false one and is kept with its reason.
ENTRIES: dict[str, tuple[str, int]] = {
    "tools/fetch_agt.py": ("fetch destination", 3),
    "tools/fetch_cedar_drt.py": ("fetch destination", 1),
    "tools/fetch_gate.py": ("fetch destination", 2),
    "tools/fetch_opa_testdata.py": ("fetch destination", 2),
    "tools/fetch_outside_corpus.py": ("fetch destination", 1),
    # Both remaining sites read `conformance/<engine>.json`: the directory is
    # this repository's, and the engine name is checked where the results file
    # is loaded, as one path component of a form the tool's own `run` writes
    # (`tests/test_an_engine_name_is_one_path_component.py`). The counts came
    # down from 3 and 2 when `cmd_digest`, which reads a file the caller names,
    # went through `read_argument`, which is this entry doing its job.
    "tools/cedar_engine_drift.py": ("own output", 2),
    "tools/opa_engine_drift.py": ("own output", 1),
    "examples/acceptance/attested.py": ("own output", 1),
    "experiments/opa_decision_log/render.py": ("own output", 2),
    "examples/cedar/build_conformance_inputs.py": ("producer input", 4),
    # The caller's own Cedar project: its policy, schema, entities and requests,
    # before any record exists.
    "examples/scope/from_cedar_files.py": ("producer input", 6),
    "experiments/rederivability/forge.py": ("producer input", 1),
    "experiments/evidence_classes/score.py": ("producer input", 1),
    # `--only` is a mutation id, and the path read with it is the mutation's
    # target, inside a copy of this tree that the tool made. The other two
    # sites are `--assemble`, which reads the results that `--shard` runs of
    # this tool wrote and refuses any that are not of the tree in hand.
    "tools/mutate.py": ("own output", 3),
}

KINDS = {"fetch destination", "own output", "producer input", "no path"}


def _caller_supplied(tree: ast.Module) -> set[str]:
    """Names carrying a value the caller supplied. Module-level bindings are
    this repository's own paths and are removed at the end."""
    consts = {
        t.id
        for n in tree.body
        if isinstance(n, (ast.Assign, ast.AnnAssign))
        for t in ([n.target] if isinstance(n, ast.AnnAssign) else n.targets)
        if isinstance(t, ast.Name)
    }
    funcs = {n.name: n for n in ast.walk(tree)
             if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))}
    cli: set[str] = set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Assign):
            src = ast.unparse(n.value)
            if "sys.argv" in src or "parse_args" in src:
                cli |= {t.id for t in ast.walk(n)
                        if isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store)}

    def tainted(node: ast.AST) -> bool:
        names = {x.id for x in ast.walk(node) if isinstance(x, ast.Name)}
        attrs = [x for x in ast.walk(node) if isinstance(x, ast.Attribute)]
        return bool(names & cli) or any(
            isinstance(x.value, ast.Name) and x.value.id in cli for x in attrs
        ) or "sys.argv" in ast.unparse(node)

    changed = True
    while changed:
        changed = False
        for n in ast.walk(tree):
            if isinstance(n, (ast.For, ast.AsyncFor)) and tainted(n.iter):
                for t in ast.walk(n.target):
                    if isinstance(t, ast.Name) and t.id not in cli:
                        cli.add(t.id)
                        changed = True
            if isinstance(n, ast.Assign) and tainted(n.value):
                for t in ast.walk(n):
                    if (isinstance(t, ast.Name) and isinstance(t.ctx, ast.Store)
                            and t.id not in cli):
                        cli.add(t.id)
                        changed = True
            if isinstance(n, ast.Call):
                fn = funcs.get(getattr(n.func, "id", None))
                if not fn:
                    continue
                for i, arg in enumerate(n.args):
                    if tainted(arg) and i < len(fn.args.args):
                        p = fn.args.args[i].arg
                        if p not in cli:
                            cli.add(p)
                            changed = True
    return cli - consts


def flagged_sites(path: str, root: Path = ROOT) -> list[tuple[int, str]]:
    """(line, function) for each read whose path carries a caller-supplied value."""
    try:
        tree = ast.parse((root / path).read_text(encoding="utf-8", errors="replace"))
    except (SyntaxError, OSError):
        return []
    whole = ast.unparse(tree)
    if "sys.argv" not in whole and "parse_args" not in whole:
        return []
    cli = _caller_supplied(tree)
    out = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        fn = getattr(node.func, "attr", None) or getattr(node.func, "id", None)
        if fn not in READS:
            continue
        bases: set[str] = set()
        for sub in ast.walk(node):
            if isinstance(sub, ast.BinOp) and isinstance(sub.op, ast.Div):
                b = sub
                while isinstance(b, ast.BinOp):
                    b = b.left
                if isinstance(b, ast.Name):
                    bases.add(b.id)
            if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name):
                bases.add(sub.value.id)
        if bases & cli:
            out.append((node.lineno, fn))
    return out


def _outside() -> list[str]:
    in_set = set(reader_run_files())
    kit = set(SECOND_IMPLEMENTER_KIT)
    return [f for f in tracked_scripts()
            if f not in in_set and f not in kit and not f.startswith(DOES_NOT_EXPORT)]


def test_every_flagged_script_is_placed():
    """The test this file is for. A file the walk flags and nobody placed fails."""
    unplaced = {f: flagged_sites(f) for f in _outside() if flagged_sites(f)}
    unplaced = {f: s for f, s in unplaced.items() if f not in ENTRIES}
    assert not unplaced, (
        "these take a path from the command line and read under it, and are in "
        "neither the set nor ENTRIES: "
        + "; ".join(f"{f} at {[ln for ln, _ in s]}" for f, s in unplaced.items())
        + ". Place each: into the reader-run set if it reads a record someone "
          "else made, or into ENTRIES with its kind and site count."
    )


@pytest.mark.parametrize("name", sorted(ENTRIES))
def test_each_entry_is_still_flagged_with_the_sites_it_names(name):
    """An entry that stopped being flagged is a decision about nothing, and one
    whose count moved is a decision about something else."""
    kind, count = ENTRIES[name]
    assert kind in KINDS, f"{name} has kind {kind!r}, which is not one of {sorted(KINDS)}"
    assert (ROOT / name).is_file(), f"{name} is an entry and is not here"
    sites = flagged_sites(name)
    assert sites, (
        f"{name} is an entry and the walk no longer flags it. Either the reads "
        "went away, in which case remove the entry, or the walk stopped seeing "
        "them, which is the failure this file exists to prevent.")
    assert len(sites) == count, (
        f"{name} is recorded with {count} sites and the walk finds {len(sites)} "
        f"at lines {[ln for ln, _ in sites]}. A read was added or removed; "
        "decide about it and change the count in the same commit.")


@pytest.mark.parametrize("name", sorted(ENTRIES))
def test_no_entry_is_also_in_the_set(name):
    """Named in both, the exception and the rule disagree."""
    assert name not in reader_run_files()


@pytest.mark.parametrize("name", sorted(ENTRIES))
def test_no_entry_is_unexported_or_in_the_kit(name):
    """Those have their own rules; an entry here would be a second reason for
    the same file and the first one read would win."""
    assert not name.startswith(DOES_NOT_EXPORT), f"{name} does not export; it needs no entry"
    assert name not in SECOND_IMPLEMENTER_KIT, f"{name} is in the kit; it needs no entry"


def test_every_member_of_the_set_that_the_walk_flags_is_a_read_it_should_hold():
    """Not an assertion about the set, a statement of the work: these are the
    sites the reads rule has to put through one function."""
    held = {f: flagged_sites(f) for f in reader_run_files() if flagged_sites(f)}
    assert held, "the walk flags nothing in the set, which would mean it sees nothing"


# --- the three propagation forms, each a version of the walk that was wrong ---

FORMS = {
    "a loop target": "import sys\nfrom pathlib import Path\nimport argparse\n"
                     "a = argparse.ArgumentParser().parse_args()\n"
                     "for p in sorted(a.files):\n    p.read_bytes()\n",
    "sys.argv into a parameter": "import sys\nfrom pathlib import Path\n"
                                 "def main(argv):\n    root = Path(argv[1])\n"
                                 "    return (root / 'record.json').read_text()\n"
                                 "main(sys.argv)\n",
    "a walked directory": "import sys\nfrom pathlib import Path\n"
                          "def main(argv):\n    root = Path(argv[1])\n"
                          "    for q in root.rglob('*'):\n        q.read_text()\n"
                          "main(sys.argv)\n",
}


@pytest.mark.parametrize("form", sorted(FORMS))
def test_the_walk_sees_each_form(form, tmp_path):
    (tmp_path / "s.py").write_text(FORMS[form], encoding="utf-8")
    assert flagged_sites("s.py", tmp_path), f"the walk does not see {form}"


def test_the_walk_does_not_flag_a_path_of_this_repositorys_own(tmp_path):
    """A module-level binding is this repository's path. Without this the walk
    flags every tool that reads its own committed data and the test is noise."""
    (tmp_path / "s.py").write_text(
        "import sys\nfrom pathlib import Path\nROOT = Path(__file__).parent\n"
        "def main(argv):\n    return (ROOT / 'committed.json').read_text()\n"
        "main(sys.argv)\n", encoding="utf-8")
    assert not flagged_sites("s.py", tmp_path)
