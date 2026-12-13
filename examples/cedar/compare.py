"""Rows where a run's outcome differs from the author's intended label."""
import json, sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from dr.canonical import read_argument, read_named
from dr.output import block, document, line  # noqa: E402
from dr import cli  # noqa: E402


def main() -> int:
    inputs = Path(sys.argv[1])
    runs = [Path(p) for p in sys.argv[2:]]
    rows = [json.loads(l) for l in read_argument(inputs).decode("utf-8").splitlines() if l.strip()]
    outs = [[json.loads(l) for l in read_named(d, "decisions.jsonl").decode("utf-8").splitlines()] for d in runs]
    names = [d.name.replace("toolcalls-", "") for d in runs]
    line(f"{'#':>2}  {'kind':11s} {'intent':6s} " + ' '.join((f'{n:9s}' for n in names)) + ' note')
    for i, r in enumerate(rows, 1):
        cells = [o[i - 1]["outcome"] for o in outs]
        if any(c != r["label"] for c in cells):
            line(f"{i:>2}  {r['input']['kind']:11s} {r['label']:6s} " + ' '.join((f'{c:9s}' for c in cells)) + ' ' + r['input']['note'][:100])
    block()
    for n, o in zip(names, outs):
        agree = sum(1 for r, x in zip(rows, o) if x["outcome"] == r["label"])
        adv = [(r, x) for r, x in zip(rows, o) if r["input"]["kind"] == "adversarial"]
        line(f"{n}: {agree} of {len(rows)} match intent; adversarial {sum((1 for r, x in adv if x['outcome'] == r['label']))} of {len(adv)}")
    return 0


if __name__ == "__main__":
    cli.run(main, 2, "nothing was compared")
