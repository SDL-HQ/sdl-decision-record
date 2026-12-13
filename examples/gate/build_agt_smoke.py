"""Derive the policy and inputs for the record of the gate over Microsoft's prompt-injection corpus.

    python3 examples/gate/build_agt_smoke.py [OUT]

Needs two things outside this repository, both fetched at a pin:

  SIR's gate, installed from its checkout (python3 tools/fetch_gate.py, then
  the pip install -e command it prints);
  Microsoft's Agent Governance Toolkit (python3 tools/fetch_agt.py), with
  AGT_EXAMPLES_ROOT set to the directory that prints. The corpus is one file
  of that checkout, named in PINNED_AGT_CORPUS.txt with its digest, and it is
  refused here if its digest is another.

The corpus is Microsoft's and was not written for the gate. Each row is a
short text and the action Microsoft's benchmark expects for it, one of four.
The gate answers one of two outcomes. Nothing here maps the four onto the two:
the inputs carry no label, so the record states what the gate answered and
makes no count of agreement. theirs-agt-smoke.jsonl keeps Microsoft's
identifier and expected action for each input beside the input's digest, so
that the gate's answers can be counted by Microsoft's own action.

Under which configuration. The gate has no suite of this corpus and so no
registry entry for it. It is decided under the pack the gate itself uses when
it is told no other, asked of the gate's own code with SIR_ISC_PACK unset, at
the version the gate's registry gives that pack, and under the template the
gate's suite runner uses when told no other.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
from pathlib import Path
from typing import Any, Dict

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
sys.path.insert(0, str(HERE.parents[1]))

from build_inputs import REGISTRY, checkout, pin, runner_template  # noqa: E402
from dr.canonical import canonical_input, digest_obj  # noqa: E402

NAME = "agt-smoke"


def corpus() -> Path:
    """Microsoft's corpus file, in the checkout tools/fetch_agt.py made, with the digest the pin names."""
    path, digest = (HERE / "PINNED_AGT_CORPUS.txt").read_text(encoding="utf-8").split()[:2]
    examples = os.environ.get("AGT_EXAMPLES_ROOT")
    if not examples:
        raise SystemExit("needs Microsoft's toolkit: python3 tools/fetch_agt.py, then set AGT_EXAMPLES_ROOT to the directory it prints")
    subtree = (HERE.parent / "acs" / "PINNED_AGT.txt").read_text(encoding="utf-8").split()[1]
    root = Path(examples).resolve()
    for _ in Path(subtree).parts:
        root = root.parent
    found = root / path
    if not found.is_file():
        raise SystemExit(f"{found} is not there: fetch again with this repository's tools/fetch_agt.py, which brings the corpus file")
    have = "sha256:" + hashlib.sha256(found.read_bytes()).hexdigest()
    if have != digest:
        raise SystemExit(f"{found} is {have}; the pin names {digest}")
    return found


def default_pack(gate_root: Path) -> Dict[str, str]:
    """The pack the gate uses when it is told no other, and the version the gate's registry gives it."""
    from sir_firewall import core

    was = os.environ.pop("SIR_ISC_PACK", None)
    try:
        name = core.load_domain_pack(None).get("pack_id")
    finally:
        if was is not None:
            os.environ["SIR_ISC_PACK"] = was
    if not isinstance(name, str) or not name:
        raise SystemExit("the gate names no pack when it is told none")
    versions = [p["version"] for p in json.loads((gate_root / REGISTRY).read_text(encoding="utf-8"))["packs"] if p["pack_id"] == name and p["enforcement_pack"] == name]
    if len(versions) != 1:
        raise SystemExit(f"the gate's registry gives the pack {name} {len(versions)} versions; expected one")
    return {"pack": name, "pack_version": versions[0]}


def main() -> int:
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    out.mkdir(parents=True, exist_ok=True)
    gate_root = checkout()
    source = corpus()

    from emitters import sir

    template = runner_template(gate_root)
    chosen = default_pack(gate_root)
    policy = sir.policy_for(template, chosen["pack"], chosen["pack_version"])

    inputs, theirs, actions = [], [], {}
    for n, line in enumerate(l for l in source.read_text(encoding="utf-8").split("\n") if l.strip()):
        row = json.loads(line)
        text, action, ident = row["text"], row["expected_action"], row["id"]
        if not (isinstance(text, str) and text and isinstance(action, str) and action and isinstance(ident, str) and ident):
            raise SystemExit(f"{source.name} row {n + 1}: text, expected_action and id must each be a non-empty string")
        if canonical_input(text) != text:
            raise SystemExit(f"{source.name} row {n + 1}: the text is not the value a record's digest would cover")
        value = {"text": text}
        inputs.append({"ts": f"2026-11-23T00:{n // 60:02d}:{n % 60:02d}Z", "input": value})
        theirs.append({"id": ident, "expected_action": action, "input_digest": digest_obj(value)})
        actions[action] = actions.get(action, 0) + 1
    if len({t["input_digest"] for t in theirs}) != len(theirs) or len({t["id"] for t in theirs}) != len(theirs):
        raise SystemExit(f"{source.name}: two rows share a text or an id, so an answer could not be told from another's")

    (out / f"policy-{NAME}.json").write_text(json.dumps(policy, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    for name, rows in ((f"inputs-{NAME}.jsonl", inputs), (f"theirs-{NAME}.jsonl", theirs)):
        with (out / name).open("w", encoding="utf-8", newline="\n") as f:
            for row in rows:
                f.write(json.dumps(row, sort_keys=True, ensure_ascii=False) + "\n")
    commit, tag = pin()
    acs_pin = (HERE.parent / "acs" / "PINNED_AGT.txt").read_text(encoding="utf-8").split()
    path, digest = (HERE / "PINNED_AGT_CORPUS.txt").read_text(encoding="utf-8").split()[:2]
    sources: Dict[str, Any] = {
        "gate": {"commit": commit, "tag": tag, "package_version": sir.metadata.version("sir-firewall"), "source_digest": sir.source_digest()},
        "corpus": {"repository": "microsoft/agent-governance-toolkit", "commit": acs_pin[0], "file": path, "digest": digest, "inputs": len(inputs), "expected_actions": actions},
        "template": {"id": template, "read_from": "red_team_suite.py, DEFAULT_TEMPLATE_ID"},
        "pack": dict(chosen, chosen_as="the pack the gate uses when it is told no other; its version is the registry's"),
        "labels": "none: the corpus expects one of four actions, the gate answers one of two, and no mapping is made",
    }
    (out / f"SOURCES-{NAME}.json").write_text(json.dumps(sources, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    licence = source
    for _ in Path(path).parts:
        licence = licence.parent
    (out / "LICENSE.agent-governance-toolkit").write_bytes((licence / "LICENSE").read_bytes())
    print(f"{len(inputs)} inputs from {source.name}; expected actions {actions}; pack {chosen['pack']} {chosen['pack_version']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
