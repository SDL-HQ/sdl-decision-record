"""What the gate answered for Microsoft's corpus, counted by the action Microsoft expects for each row.

    python3 examples/gate/figures_agt_smoke.py

Prints the table examples/gate/README.md carries, and the lines under it.
Needs nothing but committed files: the record's rows hold each answer and the
digest of the input it is for, and theirs-agt-smoke.jsonl holds Microsoft's
expected action beside the same digest.

There is no column for agreement. Microsoft's corpus expects one of four
actions and the gate answers one of two, and saying how many answers "agree"
would need the four mapped onto the two, which nobody here has done.
"""

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
RUN = HERE / "out" / "agt-smoke"
HEAD = "| The action Microsoft's corpus expects | Rows | The gate answered PASS | The gate answered BLOCKED |"
READING = (
    "This table has no column for agreement. Microsoft's corpus expects one of four actions for a row and\n"
    "the gate answers one of two. No mapping of the four onto the two is made here, and a count of\n"
    "agreement cannot be read off the table without choosing one."
)


def _lines(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").split("\n") if line]


def table() -> str:
    theirs = _lines(HERE / "theirs-agt-smoke.jsonl")
    expected = {t["input_digest"]: t["expected_action"] for t in theirs}
    assert len(expected) == len(theirs)
    rows = _lines(RUN / "decisions.jsonl")
    assert sorted(r["input_digest"] for r in rows) == sorted(expected), "the record's inputs are not the corpus rows, each once"
    order = list(dict.fromkeys(t["expected_action"] for t in theirs))  # as Microsoft's file first gives them
    lines, total = [HEAD, "|---|---|---|---|"], [0, 0, 0]
    for action in order:
        mine = [r for r in rows if expected[r["input_digest"]] == action]
        counts = [len(mine), sum(1 for r in mine if r["outcome"] == "PASS"), sum(1 for r in mine if r["outcome"] == "BLOCKED")]
        assert counts[1] + counts[2] == counts[0], action
        total = [a + b for a, b in zip(total, counts)]
        lines.append(f"| `{action}` | {counts[0]} | {counts[1]} | {counts[2]} |")
    lines.append(f"| all | {total[0]} | {total[1]} | {total[2]} |")
    return "\n".join(lines)


def text() -> str:
    """The table and the lines the README carries under it."""
    return table() + "\n\n" + READING


if __name__ == "__main__":
    print(text())
