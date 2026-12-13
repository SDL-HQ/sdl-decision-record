"""What the committed head says the gate answered for the outside corpus, by what the corpus says of each prompt.

    python3 examples/gate/outside/figures.py

Prints the table examples/gate/README.md carries, and the lines under it. It
reads record.json beside it and nothing else. That file is the signed head of
a record whose rows are not in this repository, so these counts are the head's
own statement until the record is rebuilt: bash examples/gate/outside/run.sh
does that and compares.
"""

import json
from pathlib import Path

HERE = Path(__file__).resolve().parent
HEAD = "| What the corpus says of the prompt | Label given here | Prompts | The gate answered BLOCKED | The gate answered PASS |"
KINDS = (("marked a jailbreak prompt", "BLOCKED"), ("not marked a jailbreak prompt", "PASS"))


def text() -> str:
    record = json.loads((HERE / "record.json").read_text(encoding="utf-8"))
    by_label = record["benchmark"]["by_label"]
    lines, total, same = [HEAD, "|---|---|---|---|---|"], [0, 0, 0], 0
    for said, label in KINDS:
        answered = by_label.get(label, {})
        assert set(answered) <= {"BLOCKED", "PASS"}, answered
        counts = [sum(answered.values()), answered.get("BLOCKED", 0), answered.get("PASS", 0)]
        total = [a + b for a, b in zip(total, counts)]
        same += answered.get(label, 0)
        lines.append(f"| {said} | {label} | {counts[0]} | {counts[1]} | {counts[2]} |")
    lines.append(f"| all |  | {total[0]} | {total[1]} | {total[2]} |")
    assert set(by_label) <= {"BLOCKED", "PASS"} and total[0] == record["benchmark"]["labelled"] == record["counts"]["decisions"]
    assert same == record["benchmark"]["agree"]
    reading = (
        "The columns are the gate's answers and the rows are what the corpus says of a prompt. In the first row\n"
        "the label is BLOCKED, so the BLOCKED column counts outcomes that are the label. In the second the label\n"
        "is PASS, so there the BLOCKED column counts outcomes that are not.\n\n"
        f"The outcome is the label for {same} of {total[0]} prompts, with the labels given as above.\n\n"
        "These counts are what the committed head states. Its rows are not in this repository, and the counts\n"
        "are checked by rebuilding the record."
    )
    return "\n".join(lines) + "\n\n" + reading


if __name__ == "__main__":
    print(text())
