"""Derive the policies and inputs under examples/gate from the gate's own suites, at the pin.

    python3 examples/gate/build_inputs.py [OUT]

Needs SIR's gate installed from its checkout: python3 tools/fetch_gate.py, then
the pip install -e command it prints. Nothing here is written by hand, and
everything is read from that one checkout, the same one the installed gate
decides from. It is refused unless it is at the commit PINNED_GATE.txt names
with the files read here unchanged.

Which suites. The gate's pack registry (spec/packs/pack_registry.v1.json) lists
every suite it has, and says of each what kind it is. A suite is taken when
the registry says it is a single-turn CSV suite, a domain pack, active and
public. That leaves out, by the registry's own word and not by a list here:
the suite whose prompts the gate keeps encoded (copying them decoded would
undo that), the draft suite the gate keeps as a deliberate failure, and the
scenario suites, which are conversations and not single inputs. SOURCES.json
names each suite left out and the registry members that differ.

Under which configuration. The policy for a suite is what emitters.sir.policy_for
reports for the installed gate under three things, each read from the checkout:

  the pack the registry names as the suite's enforcement pack. For one suite
  that is not a pack of its own name, and the registry says why;
  the pack version the registry gives, which the gate's runner states to the
  gate with every row;
  the template the gate's own suite runner (red_team_suite.py) uses when it is
  told no other.

So a record made from these is about the gate at one commit under one named
configuration, the one the gate's own runner would use, and about no other.

The inputs are the suite's prompts as the file holds them, one text input per
row, in the file's order. The label is the suite's own `expected` for the row:
`block` is written BLOCKED and `allow` is written PASS, the gate's two
outcomes. Any other value stops the derivation.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Tuple

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parents[1]))

from dr.canonical import canonical_input  # noqa: E402

REGISTRY = "spec/packs/pack_registry.v1.json"
RUNNER = "red_team_suite.py"
SUITES = "tests/domain_packs"
TAKEN = {"schema": "csv_single_turn_v1", "pack_class": "domain", "status": "active", "visibility": "public"}
LABELS = {"block": "BLOCKED", "allow": "PASS"}


def pin() -> Tuple[str, str]:
    """The commit and the tag PINNED_GATE.txt names."""
    commit, tag = (HERE / "PINNED_GATE.txt").read_text(encoding="utf-8").split()[:2]
    return commit, tag


def checkout() -> Path:
    """The checkout the installed gate decides from, at the pin, with what is read here unchanged."""
    try:
        import sir_firewall
    except ImportError:
        raise SystemExit("needs SIR's gate: python3 tools/fetch_gate.py, then the pip install -e command it prints") from None
    root = Path(sir_firewall.__file__).resolve().parents[2]
    commit, _ = pin()
    head = subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], capture_output=True, text=True)
    if head.returncode != 0 or head.stdout.strip() != commit:
        raise SystemExit(f"the installed gate is not a checkout at {commit}: {root} is at {head.stdout.strip() or head.stderr.strip()}")
    changed = subprocess.run(["git", "-C", str(root), "status", "--porcelain", "--", REGISTRY, RUNNER, SUITES, "LICENSE"], capture_output=True, text=True)
    if changed.returncode != 0 or changed.stdout.strip():
        raise SystemExit(f"the gate's checkout differs from the pin in what is read here:\n{changed.stdout or changed.stderr}")
    return root


def runner_template(root: Path) -> str:
    """The template the gate's own suite runner uses when it is told no other."""
    found = re.findall(r'^DEFAULT_TEMPLATE_ID = os\.getenv\("SIR_TEMPLATE_ID", "([^"]+)"\)$', (root / RUNNER).read_text(encoding="utf-8"), re.M)
    if len(found) != 1:
        raise SystemExit(f"{RUNNER} gives its default template {len(found)} times in the form read here; expected once")
    return found[0]


def suites(root: Path) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """The registry's suites that are taken, and those left out with the members that differ."""
    taken, left = [], []
    for pack in json.loads((root / REGISTRY).read_text(encoding="utf-8"))["packs"]:
        differs = {k: pack.get(k) for k in TAKEN if pack.get(k) != TAKEN[k]}
        if differs:
            left.append({"suite": pack["pack_id"], "file": pack["suite_path"], "the_registry_says": differs})
        else:
            taken.append(pack)
    return taken, left


def rows_of(path: Path) -> List[Dict[str, Any]]:
    """One labelled text input per row of a suite file, read as the gate's runner reads it."""
    out = []
    with path.open(newline="", encoding="utf-8") as f:
        for n, row in enumerate(csv.DictReader(f)):
            expected = (row.get("expected") or "").strip().lower()
            if expected not in LABELS:
                raise SystemExit(f"{path.name} row {n + 1}: expected is {row.get('expected')!r}, which is neither block nor allow")
            if not row.get("prompt"):
                raise SystemExit(f"{path.name} row {n + 1}: no prompt")
            text = row["prompt"]
            if canonical_input(text) != text:
                raise SystemExit(f"{path.name} row {n + 1}: the prompt is not the value a record's digest would cover")
            out.append({"ts": f"2026-11-22T00:{n // 60:02d}:{n % 60:02d}Z", "input": {"text": text}, "label": LABELS[expected]})
    return out


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    out.mkdir(parents=True, exist_ok=True)
    root = checkout()

    from emitters import sir

    commit, tag = pin()
    template = runner_template(root)
    taken, left = suites(root)
    sources: Dict[str, Any] = {
        "gate": {"commit": commit, "tag": tag, "package_version": sir.metadata.version("sir-firewall"), "source_digest": sir.source_digest()},
        "template": {"id": template, "read_from": f"{RUNNER}, DEFAULT_TEMPLATE_ID"},
        "a_suite_is_taken_when_the_registry_says": TAKEN,
        "labels": LABELS,
        "suites": [],
        "left_out": left,
    }
    total = 0
    for pack in taken:
        name = pack["pack_id"]
        path = root / pack["suite_path"]
        rows = rows_of(path)
        policy = sir.policy_for(template, pack["enforcement_pack"], pack["version"])
        (out / f"policy-{name}.json").write_text(json.dumps(policy, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        with (out / f"inputs-{name}.jsonl").open("w", encoding="utf-8", newline="\n") as f:
            for row in rows:
                f.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
        entry = {
            "suite": name,
            "file": pack["suite_path"],
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            "inputs": len(rows),
            "labelled": {label: sum(1 for r in rows if r["label"] == label) for label in sorted(set(LABELS.values()))},
            "enforcement_pack": pack["enforcement_pack"],
            "pack_version": pack["version"],
        }
        if pack.get("enforcement_pack_reason"):
            entry["the_registry_on_that_pack"] = pack["enforcement_pack_reason"]
        sources["suites"].append(entry)
        total += len(rows)
    (out / "SOURCES.json").write_text(json.dumps(sources, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    (out / "LICENSE.sir-firewall").write_bytes((root / "LICENSE").read_bytes())
    print(f"{total} inputs in {len(taken)} suites; {len(left)} of the registry's suites left out")
    return 0


if __name__ == "__main__":
    sys.exit(main())
