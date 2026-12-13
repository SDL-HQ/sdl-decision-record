"""What the gate decided for each suite against the suite's own labels, counted from the records' rows.

    python3 examples/gate/figures.py

Prints the table examples/gate/README.md carries, and the lines under it.
Needs nothing but the committed records: the rows hold each outcome and each
label, and each record's retained policy names the pack it was decided under.

The columns do not all read the same way, and the headings say which way each
reads. The first count is rows where the outcome is the suite's label. The
last two are rows where it is not.
"""

import json
from pathlib import Path

OUT = Path(__file__).resolve().parent / "out"
HEAD = (
    "| Suite | Pack it was decided under | Decisions | Outcome is the suite's label "
    "| Outcome is not the label: labelled BLOCKED, gate passed | Outcome is not the label: labelled PASS, gate blocked |"
)
READING = (
    "The columns read two ways. The first count is rows where the gate's outcome is the suite's label.\n"
    "The last two are rows where it is not, by label: a larger number there is more rows decided\n"
    "against their label, and a full count is every such row."
)


def _records():
    """Each suite record: its name, the pack its retained policy names, and its rows."""
    for run in sorted(OUT.glob("suite-*")):  # the suite records, and not any other record kept beside them
        rows = [json.loads(line) for line in (run / "decisions.jsonl").read_text(encoding="utf-8").split("\n") if line]
        pack = json.loads((run / "policy.json").read_text(encoding="utf-8"))["pack"]
        yield run.name[len("suite-"):], pack, rows


def table() -> str:
    lines = [HEAD, "|---|---|---|---|---|---|"]
    total = [0, 0, 0, 0, 0, 0]
    for name, pack, rows in _records():
        block = [r for r in rows if r["label"] == "BLOCKED"]
        allow = [r for r in rows if r["label"] == "PASS"]
        assert len(block) + len(allow) == len(rows), name
        counts = [
            len(rows),
            sum(1 for r in rows if r["outcome"] == r["label"]),
            sum(1 for r in block if r["outcome"] == "PASS"), len(block),
            sum(1 for r in allow if r["outcome"] == "BLOCKED"), len(allow),
        ]
        total = [a + b for a, b in zip(total, counts)]
        lines.append(f"| `{name}` | `{pack}` | {counts[0]} | {counts[1]} of {counts[0]} | {counts[2]} of {counts[3]} | {counts[4]} of {counts[5]} |")
    lines.append(f"| all |  | {total[0]} | {total[1]} of {total[0]} | {total[2]} of {total[3]} | {total[4]} of {total[5]} |")
    return "\n".join(lines)


def packs() -> str:
    """One sentence for each suite decided under a pack that is not of its own name."""
    out = []
    for name, pack, _ in _records():
        if pack != name:
            out.append(
                f"`{name}` was decided under the `{pack}` pack and not under a pack of its own name. That is the pack\n"
                f"the gate's registry names for the suite, and `policy-{name}.json` carries it."
            )
    return "\n\n".join(out)


def text() -> str:
    """The table and the lines the README carries under it."""
    return "\n\n".join(part for part in (table(), READING, packs()) if part)


if __name__ == "__main__":
    print(text())
