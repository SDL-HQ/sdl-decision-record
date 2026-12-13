"""Each record's decisions against the decision Microsoft states for the same input, counted from the rows."""

import json
from pathlib import Path

OUT = Path(__file__).resolve().parent / "out"

total = agree = 0
for run in sorted(p for p in OUT.iterdir() if (p / "decisions.jsonl").is_file()):
    rows = [json.loads(line) for line in (run / "decisions.jsonl").read_text(encoding="utf-8").split("\n") if line]
    same = sum(1 for r in rows if r["outcome"] == r["label"])
    differ = [f"decision {r['seq']}: {r['outcome']}, stated {r['label']}" for r in rows if r["outcome"] != r["label"]]
    print(f"{run.name}: {same} of {len(rows)} agree" + ("" if not differ else "; " + "; ".join(differ)))
    total += len(rows)
    agree += same
print(f"all: {agree} of {total} agree")
