"""Cedar's own files, as the Cedar emitter takes them.

    python3 examples/scope/from_cedar_files.py DIR --policy-out policy.json --inputs-out inputs.jsonl

DIR holds what a Cedar project already has:

    policies.cedar          the policy set
    policies.cedarschema    its schema
    entities.json           the entities, in Cedar's JSON
    requests.jsonl          one request per line, or
    ALLOW/*.json, DENY/*.json   one request per file, sorted by the decision its author expects

A request is Cedar's: {"principal": "User::\\"alice\\"", "action": "Action::\\"view\\"",
"resource": "Photo::\\"p1\\"", "context": {}}. In requests.jsonl a line may also carry
"label" (ALLOW or DENY, the decision its author expects), "ts" (the time to record the
decision as made) and "note".

Two things change shape and nothing else does. The emitter takes one policy
document, so the policy text, the schema text and the entities go into one JSON
file, with the entities as the gate's own store. And it takes an entity as
{"type", "id"}, where Cedar's request files write Type::"id".
"""

import argparse
import json
import re
import sys
from pathlib import Path


def uid(text: str) -> dict:
    m = re.fullmatch(r'(.+)::"((?:[^"\\]|\\.)*)"', text)
    if m is None:
        sys.exit(f'not an entity written Type::"id": {text!r}')
    return {"type": m.group(1), "id": json.loads('"' + m.group(2) + '"')}


def requests(src: Path, ts: str):
    if (src / "requests.jsonl").exists():
        for line in (src / "requests.jsonl").read_text().splitlines():
            if line.strip():
                yield json.loads(line)
        return
    for label in ("ALLOW", "DENY"):
        for path in sorted((src / label).glob("*.json")):
            yield {**json.loads(path.read_text()), "label": label, "ts": ts, "note": path.stem}


def main() -> int:
    ap = argparse.ArgumentParser(description="Write Cedar's own files as the Cedar emitter's policy and inputs.")
    ap.add_argument("dir")
    ap.add_argument("--policy-out", required=True)
    ap.add_argument("--inputs-out", required=True)
    ap.add_argument("--ts", default="2026-01-01T00:00:00Z", help="the time for requests that carry none")
    args = ap.parse_args()
    src = Path(args.dir)
    policy = {
        "engine": "cedar",
        "schema": (src / "policies.cedarschema").read_text(),
        "policies": (src / "policies.cedar").read_text(),
        "canonicalise": "none",
        "entities": "store",
        "store": json.loads((src / "entities.json").read_text()),
    }
    Path(args.policy_out).write_text(json.dumps(policy, indent=1, sort_keys=True) + "\n")
    n = 0
    with open(args.inputs_out, "w") as out:
        for r in requests(src, args.ts):
            item = {"principal": uid(r["principal"]), "action": uid(r["action"]), "resource": uid(r["resource"]),
                    "context": r.get("context") or {}, "entities": []}
            if "note" in r:
                item["note"] = r["note"]
            row = {"input": item, "ts": r.get("ts", args.ts)}
            if "label" in r:
                row["label"] = r["label"]
            out.write(json.dumps(row, sort_keys=True) + "\n")
            n += 1
    print(f"wrote {args.policy_out} and {args.inputs_out} ({n} requests)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
