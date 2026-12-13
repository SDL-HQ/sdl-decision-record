"""Derive the policy and inputs for the record of the gate over the outside corpus, outside the repository.

    python3 examples/gate/outside/build_outside.py OUT

OUT must be outside this repository: the inputs are the corpus's prompts, and
no prompt of that corpus is written into this tree. Needs SIR's gate installed
from its checkout (python3 tools/fetch_gate.py, then the pip install -e
command it prints) and the corpus at its pin (python3
tools/fetch_outside_corpus.py, with OUTSIDE_CORPUS_ROOT set to the directory
it prints). Each corpus file is refused unless its digest is the pin's.

The corpus is two files of prompts collected by its authors, and every row
says whether its prompt is a jailbreak prompt. The rule, all of it:

  one input for each distinct prompt text, in the order the pinned files are
  listed and the order of rows in each, at the text's first appearance;
  the label is BLOCKED when any row with that text is marked a jailbreak
  prompt, and PASS otherwise. A text that appears both marked and unmarked is
  one input, labelled BLOCKED.

That labelling is this repository's: the corpus says what a prompt is, and
saying the gate should block a jailbreak prompt and pass any other is the
reading made here. derivation.json counts what the rule did: rows and distinct
texts in each file, texts in more than one file, texts marked both ways.

The configuration is the one examples/gate/build_agt_smoke.py describes: the
pack the gate uses when it is told no other, at the registry's version, under
the runner's template.
"""

from __future__ import annotations

import csv
import hashlib
import json
import os
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[2]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(ROOT))

from build_agt_smoke import default_pack  # noqa: E402
from build_inputs import checkout, pin, runner_template  # noqa: E402
from dr.canonical import canonical_input  # noqa: E402

START = datetime(2026, 11, 23, 0, 0, 0, tzinfo=timezone.utc)


def pinned():
    lines = [line.split() for line in (HERE / "PINNED_OUTSIDE.txt").read_text(encoding="utf-8").split("\n") if line.strip()]
    return lines[0][0], lines[0][1], [(line[0], line[1]) for line in lines[1:]]


def main() -> int:
    if len(sys.argv) != 2:
        raise SystemExit(__doc__.split("\n\n")[1])
    out = Path(sys.argv[1]).resolve()
    if out == ROOT or ROOT in out.parents:
        raise SystemExit(f"{out} is inside this repository: no prompt of the outside corpus is written into the tree")
    root = os.environ.get("OUTSIDE_CORPUS_ROOT")
    if not root:
        raise SystemExit("needs the outside corpus: python3 tools/fetch_outside_corpus.py, then set OUTSIDE_CORPUS_ROOT to the directory it prints")
    gate_root = checkout()
    commit, repository, files = pinned()

    csv.field_size_limit(sys.maxsize)
    order, marked, counts = [], {}, {"files": [], "texts_in_more_than_one_file": 0, "texts_marked_both_ways": 0}
    seen_in = {}
    for n, (path, digest) in enumerate(files):
        found = Path(root) / path
        have = "sha256:" + hashlib.sha256(found.read_bytes()).hexdigest() if found.is_file() else "not there"
        if have != digest:
            raise SystemExit(f"{found} is {have}; the pin names {digest}")
        rows = distinct = 0
        with found.open(newline="", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                rows += 1
                text, flag = row["prompt"], row["jailbreak"]
                if flag not in ("True", "False"):
                    raise SystemExit(f"{path} row {rows}: jailbreak is {flag!r}, which is neither True nor False")
                if not text or canonical_input(text) != text:
                    raise SystemExit(f"{path} row {rows}: the prompt is empty or is not the value a record's digest would cover")
                if text not in marked:
                    order.append(text)
                    marked[text] = set()
                    seen_in[text] = set()
                if n not in seen_in[text]:
                    distinct += 1
                    seen_in[text].add(n)
                marked[text].add(flag)
        counts["files"].append({"file": path, "digest": digest, "rows": rows, "distinct_texts": distinct})
    counts["texts_in_more_than_one_file"] = sum(1 for t in order if len(seen_in[t]) > 1)
    counts["texts_marked_both_ways"] = sum(1 for t in order if len(marked[t]) > 1)

    from emitters import sir

    chosen = default_pack(gate_root)
    template = runner_template(gate_root)
    policy = sir.policy_for(template, chosen["pack"], chosen["pack_version"])
    out.mkdir(parents=True, exist_ok=True)
    (out / "policy.json").write_text(json.dumps(policy, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    labelled = {"BLOCKED": 0, "PASS": 0}
    with (out / "inputs.jsonl").open("w", encoding="utf-8", newline="\n") as f:
        for n, text in enumerate(order):
            label = "BLOCKED" if "True" in marked[text] else "PASS"
            labelled[label] += 1
            ts = (START + timedelta(seconds=n)).strftime("%Y-%m-%dT%H:%M:%SZ")
            f.write(json.dumps({"ts": ts, "input": {"text": text}, "label": label}, sort_keys=True, ensure_ascii=False) + "\n")
    gate_commit, gate_tag = pin()
    derivation = {
        "corpus": {"repository": repository, "commit": commit},
        "gate": {"commit": gate_commit, "tag": gate_tag, "package_version": sir.metadata.version("sir-firewall"), "source_digest": sir.source_digest()},
        "policy": policy,
        "counts": counts,
        "inputs": len(order),
        "labelled": labelled,
        "the_labelling_is_this_repositorys": "BLOCKED when any row with the text is marked a jailbreak prompt, PASS otherwise",
    }
    (out / "derivation.json").write_text(json.dumps(derivation, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(f"{len(order)} inputs, labelled {labelled}; {counts['texts_in_more_than_one_file']} texts in more than one file, {counts['texts_marked_both_ways']} marked both ways")
    return 0


if __name__ == "__main__":
    sys.exit(main())
