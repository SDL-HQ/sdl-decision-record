"""The reader-run set: the scripts a reader runs on a record someone else made.

Why this exists. The release procedure refuses a release whose
reader-run files have changed since the recorded hostile pass, and it compares a
digest of this set. The set was derived three ways in as many weeks and each
derivation was a second copy of the identity: the gate held one, the rule tests
would have held another. This module is the one definition. The gate imports it,
the rule tests import it, and nothing else computes it.

The rule, stated by role. A file is in the set when it reads a record, or a file
a record names, or a report made from one, that the caller did not make.

How that is turned into code:

- the whole of `dr/` and `emitters/`, which are the format and the deciders;
- five entry points by name, because a reader is pointed at them;
- whatever those import from this repository;
- five more that take a run directory, or a file inside one, from their command
  line and read or write the record's files there. They are named rather than
  derived because deriving them needs the syntax-tree walk in
  `tests/test_the_reader_run_set_is_by_role.py`, and a definition that imported
  its own test could not be checked by it.

**Python imports are followed. Shell invocations are not**, and that is a
decision rather than an omission. `examples/acceptance/run.sh` runs
`examples/acceptance/attested.py` and `examples/acceptance/other_toolgate.py`;
both build or manipulate the record that procedure itself produces, so neither
takes a record from someone else and neither belongs in the set. Following the
shell would add them and make this 41. If a later change teaches the walk to
read shell, these two need their own exclusion first.

What is deliberately not here. The exporter. `tools/` exports wholesale and
the release machinery does not export itself, so a definition that imported the
exporter would be absent from the tree a reader has, and the rule tests run in
that tree. The paths that do not export are an exclusion rule below instead, and
a test beside the exporter holds that rule to it in both directions.
"""

from __future__ import annotations

import ast
import subprocess
from pathlib import Path

HERE = Path(__file__).resolve().parent.parent

READER_RUN_TREES = ("dr", "emitters")

READER_RUN_ENTRY_POINTS = (
    "tools/verify_arrival.py",
    "tools/rederive.py",
    "tools/corpus_coverage.py",
    "examples/consume.py",
    "examples/acceptance/run.sh",
)

# Each takes a run directory, or a file inside one, from its command line and
# reads or writes the record's files there. Found by the syntax-tree walk, not
# by reading intent: four were classified as capture scripts and one as a
# producer-side demonstration before the walk was run over all of them.
READER_RUN_ALSO = {
    "examples/cedar/replay_with.py":
        "takes a run directory and a policy file from argv; a transcript shows the command",
    "examples/cedar/compare.py":
        "takes a run directory from argv",
    "tools/truncate.py":
        "takes a run directory from argv and writes a second one",
    "examples/acceptance/forge.py":
        "takes a run directory from argv and rewrites the record's files in it",
    "tools/check_canonical_identity.py":
        "takes a run directory from argv",
}

# A second implementation of the specification, scored against this
# repository's conformance corpus. Each refuses to import `dr`, `emitters` or
# `tools` by design, which is the whole point of it, so none can use the one
# read function and a second guard inside it would be the same check written
# twice. Held by tests/test_the_second_implementer_kit_stands_alone.py.
SECOND_IMPLEMENTER_KIT = (
    "experiments/spec_sufficiency/verifier.py",
    "tools/verifier_score.py",
    "conformance/verifier/score.py",
)

# Paths a checkout may track that the published tree does not carry, so a
# reader never has them. They are not named in this file, because this file is
# published and what is left out of a tree has no place in it. A checkout that
# holds such paths lists them, one prefix per line, in the file named below; a
# published tree has no such file and the list is empty there.
NOT_PUBLISHED_LIST = ".not-published"


def _not_published(root: Path | None = None) -> tuple[str, ...]:
    listing = (root or HERE) / NOT_PUBLISHED_LIST
    if not listing.is_file():
        return ()
    return tuple(line.strip() for line in listing.read_text(encoding="utf-8").splitlines()
                 if line.strip() and not line.lstrip().startswith("#"))


DOES_NOT_EXPORT = _not_published()

# Ordered; the first match decides. A tracked script that matches no rule and
# is not in the set fails the test, so a new file forces a decision.
EXCLUSIONS: tuple[tuple[str, str], ...] = tuple(
    (prefix, "does not export; a reader never has it") for prefix in DOES_NOT_EXPORT) + (
    ("experiments/spec_sufficiency/verifier.py", "the second-implementer kit: runs without this repository's packages by design"),
    ("tools/verifier_score.py", "the second-implementer kit: runs without this repository's packages by design"),
    ("conformance/verifier/score.py", "the second-implementer kit: a build output of tools/verifier_conformance.py, held by its test"),
    ("tools/reader_run.py", "computes this set from the repository's tracked files; takes no record"),
    ("tools/fetch_", "fetches a pinned commit or tag and checks it against a digest held here; takes no record"),
    ("tools/mutate.py", "generates the mutation table over copies of this tree; takes no record"),
    ("tools/cedar_engine_drift.py", "measures engine versions over a fetched corpus and writes the evidence; producer side"),
    ("tools/opa_engine_drift.py", "measures engine versions over a fetched corpus and writes the evidence; producer side"),
    ("tools/cedar_conformance.py", "runs the fetched Cedar corpus and writes the figures; producer side"),
    ("tools/verifier_conformance.py", "packages this repository's conformance corpus for a second verifier"),
    ("tools/readme_exit_codes.py", "writes the README's exit-code table from the constants"),
    ("examples/acceptance/attested.py", "the acceptance procedure's own builder, applied to the record it builds"),
    ("examples/acceptance/other_toolgate.py", "the acceptance procedure's own fixture decider"),
    ("examples/cedar/build_", "derives an example's committed policies and inputs; producer side"),
    ("examples/opa/build_", "derives an example's committed policies and inputs; producer side"),
    ("examples/gate/build_", "derives an example's committed policies and inputs; producer side"),
    ("examples/gate/outside/build_", "derives an example's committed policies and inputs; producer side"),
    ("examples/acs/build_", "derives an example's committed policies and inputs; producer side"),
    ("examples/acs/agreement.py", "counts committed records against another vendor's stated decisions; no argument"),
    ("examples/opa/", "capture: comparisons and measurements over the committed OPA records"),
    ("examples/cedar/", "capture: called by run.sh on this repository's own runs"),
    ("examples/gate/", "capture: builds this repository's example records and writes their transcripts"),
    ("examples/acs/", "capture: builds this repository's example records and writes their transcripts"),
    ("examples/scope/from_cedar_files.py", "writes the caller's own Cedar files as the emitter takes them; producer side"),
    ("examples/scope/", "capture: builds this repository's example records and writes their transcripts"),
    ("examples/run.sh", "capture: builds this repository's example records and writes their transcripts"),
    ("experiments/", "an experiment's own scripts, run by its page over data committed here or fetched at a pin"),
    ("conformance/", "packaging for a second verifier over this repository's corpus"),
)


def tracked_scripts(root: Path | None = None) -> list[str]:
    """Every tracked `.py` and `.sh` outside `tests/`, which is the domain."""
    root = root or HERE
    out = subprocess.run(["git", "ls-files"], cwd=root, capture_output=True,
                         text=True, check=True).stdout.split("\n")
    return sorted(f for f in out
                  if f and (f.endswith(".py") or f.endswith(".sh"))
                  and not f.startswith("tests/"))


def _repo_paths(module: str, tracked: set[str]) -> list[str]:
    candidates = (module.replace(".", "/") + ".py",
                  module.replace(".", "/") + "/__init__.py")
    return [c for c in candidates if c in tracked]


def _imports(path: Path) -> list[str]:
    try:
        tree = ast.parse(path.read_text(encoding="utf-8", errors="replace"))
    except (SyntaxError, OSError):
        return []
    names = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module and node.level == 0:
            names.append(node.module)
            # `from tools import arrive` names a module in what looks like a
            # symbol position, so each imported name is tried as a submodule
            # too. Without this, a reader-run file reached that way is absent
            # from the set and nothing says so.
            names += [f"{node.module}.{a.name}" for a in node.names]
    return names


def reader_run_files(root: Path | None = None) -> list[str]:
    """The set, derived from this tree. Sorted, repository-relative."""
    root = root or HERE
    tracked = set(tracked_scripts(root))
    seeds = {f for f in tracked if f.split("/")[0] in READER_RUN_TREES}
    # A declared file that is not tracked refuses rather than being skipped.
    # Skipping it would shrink the set and move the digest with no statement of
    # why, which is the shape of a renamed entry point going unnoticed.
    declared = set(READER_RUN_ENTRY_POINTS) | set(READER_RUN_ALSO)
    missing = sorted(declared - tracked)
    if missing:
        raise RuntimeError(
            f"declared as reader-run and not tracked: {missing}. "
            "Either the file moved and the declaration needs the new path, or "
            "it is gone and the declaration needs removing.")
    seeds |= declared

    # Follow Python imports only. See the module docstring on shell.
    found: set[str] = set()
    stack = list(seeds)
    while stack:
        f = stack.pop()
        if f in found:
            continue
        found.add(f)
        if not f.endswith(".py"):
            continue
        for module in _imports(root / f):
            for p in _repo_paths(module, tracked):
                if p not in found:
                    stack.append(p)
    return sorted(found)


def _is_empty_package_marker(path: str, root: Path) -> bool:
    """An `__init__.py` holding no statements. A condition, not a path rule, so
    that an `__init__.py` someone later puts code into is unclassified and has
    to be placed rather than inheriting a package marker's exemption."""
    if Path(path).name != "__init__.py":
        return False
    try:
        return not ast.parse((root / path).read_text(encoding="utf-8")).body
    except (SyntaxError, OSError):
        return False


def exclusion_for(path: str, root: Path | None = None) -> str | None:
    """The reason this script is not reader-run, or None. First match decides."""
    for pattern, reason in EXCLUSIONS:
        if path == pattern or path.startswith(pattern):
            return reason
    if _is_empty_package_marker(path, root or HERE):
        return "package marker; holds no statements"
    return None


def unclassified(root: Path | None = None) -> list[str]:
    """Tracked scripts in neither the set nor the exclusions."""
    in_set = set(reader_run_files(root))
    root = root or HERE
    return [f for f in tracked_scripts(root)
            if f not in in_set and exclusion_for(f, root) is None]


def main() -> int:
    import json
    files = reader_run_files()
    bad = unclassified()
    print(json.dumps({"count": len(files), "files": files,
                      "unclassified": bad}, indent=1))
    return 2 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
