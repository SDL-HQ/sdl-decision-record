"""Section 5 of `examples/opa/TRANSCRIPT.md` is what `examples/opa/evidence_check.py` prints over the files in hand.

The transcript is captured by `examples/opa/run.sh`, and CI re-runs the whole
capture under three pinned OPA binaries and fails on any difference. That check
lives only in CI, because it needs the binaries. Section 5 does not: it is the
established-versions rule applied to every file under
`examples/opa/conformance/`, naming each file's digest, and it runs on the
committed files alone. When the drift measurement added releases, or replaced
a file and moved its digest, the committed transcript kept the old block and
the suite passed; the capture comparison caught it in CI only. This test holds
that block here.

Breaking this: add, replace or remove a file under `examples/opa/conformance/`
without re-running the capture.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
TRANSCRIPT = ROOT / "examples" / "opa" / "TRANSCRIPT.md"
CHECK = ROOT / "examples" / "opa" / "evidence_check.py"


def test_section_5_is_what_evidence_check_prints_now():
    text = TRANSCRIPT.read_text(encoding="utf-8")
    m = re.search(r"```\n\$ python3 examples/opa/evidence_check\.py\n(.*?)\n\[exit (\d+)\]\n```", text, re.S)
    assert m, "the transcript has no evidence_check.py block"
    committed, exit_code = m.group(1), int(m.group(2))
    p = subprocess.run([sys.executable, str(CHECK)], cwd=ROOT, capture_output=True, text=True)
    assert p.returncode == exit_code
    assert p.stdout.rstrip("\n") == committed, "examples/opa/TRANSCRIPT.md section 5 is not what evidence_check.py prints over the files in hand; re-run examples/opa/run.sh"
