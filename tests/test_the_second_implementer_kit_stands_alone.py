"""The second-implementer kit imports nothing from this repository.

Three scripts read a record directory a caller names and are deliberately not
in the reader-run set: `experiments/spec_sufficiency/verifier.py`, written from
SPEC alone, and `tools/verifier_score.py` with its build output
`conformance/verifier/score.py`, which score a verifier against this
repository's conformance corpus.

They are out because each runs without this repository's packages by design.
That is the whole point of the second implementation: a verifier that imported
`dr` would be testing `dr` against itself. So none of them can use the one read
function the reader-run set is held to, and a second guard written inside them
would be the same check written twice, which is this repository's recurring
defect.

The exemption is therefore only honest while the premise holds. This test holds
it. If one of these ever imports `dr`, `emitters` or `tools`, the reason for the
exemption is gone and the file belongs in the set with the guards that come
with it.

Breaking this: add `from dr.canonical import digest_obj` to any of the three.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]

import sys

sys.path.insert(0, str(ROOT))
from tools.reader_run import SECOND_IMPLEMENTER_KIT, reader_run_files  # noqa: E402

OURS = ("dr", "emitters", "tools")


def _imported_names(path: Path) -> list[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    out: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            out += [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom) and node.module:
            out.append(node.module)
    return out


@pytest.mark.parametrize("name", SECOND_IMPLEMENTER_KIT)
def test_it_imports_nothing_of_ours(name):
    path = ROOT / name
    assert path.is_file(), f"{name} is named in the kit and is not here"
    offending = [m for m in _imported_names(path) if m.split(".")[0] in OURS]
    assert not offending, (
        f"{name} imports {offending} from this repository. The kit is exempt "
        "from the one-read-function rule because it runs without our packages; "
        "an import means the exemption no longer holds and the file belongs in "
        "the reader-run set."
    )


@pytest.mark.parametrize("name", SECOND_IMPLEMENTER_KIT)
def test_it_is_not_also_in_the_reader_run_set(name):
    """Named in both lists, the exemption and the rule would disagree and the
    first list consulted would win."""
    assert name not in reader_run_files()
