"""Re-derivation reads only corpus files the record's policy names, and one variable of this machine.

`tools/rederive.py` rebuilds an engine request from a corpus pointer, which
comes from a retained input. It joined the pointer to the corpus root and
read it, and then read the policy, schema and entity files that file named,
without asking whether the record's policy named any of them. A retained
input is the producer's, so the pointer chose a file on the machine doing the
re-derivation. The record's policy could likewise name any environment
variable as its corpus root.

The tool is run in a process of its own, as in tests/test_rederive.py: it
blocks the producer's decision code from being imported, and importing it
here would block the tests that exercise the emitters.

Breaking this: read `root / raw["test"]` without checking it is in the policy's `files`.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
NAMED, UNNAMED = "tests/decimal/1.json", "tests/decimal/2.json"


def _in_its_own_process(code: str, *args: str, env=None) -> dict:
    p = subprocess.run([sys.executable, "-c", code, *args], cwd=ROOT, capture_output=True, text=True, env=env)
    assert p.returncode == 0, p.stderr
    return json.loads(p.stdout)


POINTERS = r'''
import json, sys
sys.path.insert(0, ".")
import tools.rederive as R
from pathlib import Path
root, named_test = Path(sys.argv[1]), sys.argv[2]
test = json.loads((root / named_test).read_text())
named = {named_test: "sha256:" + "0" * 64, **{test[k]: "sha256:" + "0" * 64 for k in ("policies", "schema", "entities") if test.get(k)}}
out = {"refused": {}}
for pointer in sys.argv[3:]:
    try:
        R.rebuild_conformance_request({"test": pointer, "request": 0}, root, named); out["refused"][pointer] = None
    except ValueError as e:
        out["refused"][pointer] = str(e)
try:
    R.rebuild_conformance_request({"test": named_test, "request": 0}, root, {named_test: named[named_test]}); out["its_own_policy_file_unnamed"] = None
except ValueError as e:
    out["its_own_policy_file_unnamed"] = str(e)
out["named_is_read"] = "principal" in R.rebuild_conformance_request({"test": named_test, "request": 0}, root, named)[0]
print(json.dumps(out))
'''


def test_a_pointer_to_a_file_the_policy_does_not_name_is_refused(tmp_path):
    root = tmp_path / "corpus"
    shutil.copytree(ROOT / "vendor" / "cedar-integration-tests", root)
    (tmp_path / "outside.json").write_text((root / UNNAMED).read_text())
    pointers = [UNNAMED, "../outside.json", str(tmp_path / "outside.json")]
    out = _in_its_own_process(POINTERS, str(root), NAMED, *pointers)
    for pointer in pointers:
        assert "does not name corpus file" in (out["refused"][pointer] or ""), pointer
    assert "does not name corpus file" in (out["its_own_policy_file_unnamed"] or "")
    assert out["named_is_read"] is True


VARIABLE = r'''
import json, sys
sys.path.insert(0, ".")
import tools.rederive as R
root, why = R._resolve_corpus({"corpus": "cedar-integration-tests",
                               "root": "$A_SECRET_OF_THE_READERS", "files": {"x": "sha256:" + "0" * 64}})
print(json.dumps({"root": None if root is None else str(root), "why": why}))
'''


def test_the_record_does_not_choose_which_variable_of_this_machine_is_read():
    import os

    out = _in_its_own_process(VARIABLE, env={**os.environ, "A_SECRET_OF_THE_READERS": "/the/value/of/a/secret"})
    assert out["root"] is None, out
    # the two things that matter: the variable is not read, and its value is not
    # printed back. The refusal names the table's own names instead.
    assert "/the/value/of/a/secret" not in out["why"], out["why"]
    assert "$CEDAR_DRT_ROOT" in out["why"], out["why"]
