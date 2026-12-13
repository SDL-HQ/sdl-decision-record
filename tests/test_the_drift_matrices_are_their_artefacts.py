"""`examples/opa/DRIFT.md` and `examples/cedar/DRIFT.md` are what `matrix` writes over the committed run files.

Each page says every number on it is read from a run and none is written by
hand. This renders each page again from the committed artefacts and requires
the committed page to be that rendering, byte for byte, so a page edited by
hand, or left behind when a run file changed, fails here.

Breaking this: change a figure on either page, or a run file under
`examples/*/conformance/` or `examples/*/drt-results-by-engine.json`, without
rendering again.
"""

from __future__ import annotations

import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools import cedar_engine_drift as CEDAR  # noqa: E402
from tools import opa_engine_drift as OPA  # noqa: E402


@pytest.mark.parametrize("tool,page", [(OPA, ROOT / "examples" / "opa" / "DRIFT.md"), (CEDAR, ROOT / "examples" / "cedar" / "DRIFT.md")])
def test_the_committed_page_is_the_rendering(tool, page, tmp_path):
    out = tmp_path / "DRIFT.md"
    assert tool.cmd_matrix(out) == 0
    assert out.read_bytes() == page.read_bytes(), f"{page.relative_to(ROOT)} is not what `matrix` writes; render it again"
