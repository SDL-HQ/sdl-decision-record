"""Derive the policies and inputs under examples/acs from Microsoft's Agent Governance Toolkit examples.

    AGT_EXAMPLES_ROOT=$(python3 tools/fetch_agt.py | tail -1) OPA_BIN=/path/to/opa python3 examples/acs/build_inputs.py [OUT]

Nothing here is written by hand. For each example:

  the policy is the example's own Rego, every .rego file under its policy
  folder that is not a test, with the map from intervention point to query
  its manifest gives, and the builtins the engine says it needs: the names
  the engine's parser finds it calling, and any more the engine's own check
  then reports as undefined (the compiler writes some forms as calls that the
  syntax tree does not show);

  the inputs are Microsoft's, with the decision Microsoft states for each as
  the label. For the bank agent they are the nine canonical policy inputs it
  ships as files, labelled from the table in its own demo. For the others
  they are the inputs written in the example's own Rego tests: each test
  evaluates one rule `with input as` a literal and states the decision it
  expects. The test file is read through the engine's parser (`opa parse`),
  so what counts as a literal is the engine's reading and not a pattern here.

The canonical inputs are what a host would hand the policy. The inputs taken
from tests are small partial inputs written for unit tests, and are not that.
OUT/SOURCES.json says which is which, and names every test left out and why.

An input is written here as the value a record's digest covers (SPEC §2), which
is the value the decider is given. For all but one that is the value as
Microsoft's file writes it. One canonical input writes a whole number as 0.0;
the record format writes that number 0, the digest is the same either way, and
SOURCES.json names the input.
"""

import json
import os
import re
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
sys.path.insert(0, str(ROOT))

EXAMPLES = [  # the name a record is filed under here, and the example's folder under policy-engine/examples
    ("bank_agent", "bank_agent"),
    ("coding_agent", "coding_agent"),
    ("records_agent", "records_agent"),
    ("research_agent", "research_agent"),
    ("support_agent", "support_agent"),
    ("bank_manager", "from_agentshield/agents/bank-manager"),
    ("document_dlp", "from_agentshield/agents/document-dlp"),
    ("workiq_collaboration_dlp", "from_agentshield/policies/workiq-collaboration-dlp"),
    ("autogen_team_quickstart", "from_agentshield/quickstarts/autogen-team-quickstart"),
    ("crewai_invoice_quickstart", "from_agentshield/quickstarts/crewai-invoice-quickstart"),
    ("langchain_quickstart", "from_agentshield/quickstarts/langchain-quickstart"),
]
DEMO_ROW = re.compile(r'\("(\w+)", "([\w.]+canonical\.json)", "(\w+)", (?:True|False)\)')


class NotALiteral(ValueError):
    pass


def _opa() -> str:
    from emitters.opa import opa_bin

    return opa_bin()


def parse(path: Path) -> Dict[str, Any]:
    done = subprocess.run([_opa(), "parse", "-f", "json", str(path)], capture_output=True, text=True)
    if done.returncode != 0:
        raise SystemExit(f"opa parse {path}: {done.stderr.strip()[:300]}")
    return json.loads(done.stdout)


def literal(term: Dict[str, Any]) -> Any:
    """A term of the engine's syntax tree as the JSON value it writes, or NotALiteral."""
    kind, value = term.get("type"), term.get("value")
    if kind in ("string", "boolean", "null"):
        return value
    if kind == "number":
        number = json.loads(str(value))
        if isinstance(number, bool) or not isinstance(number, (int, float)):
            raise NotALiteral("a number the parser gave in another form")
        return number
    if kind == "array":
        return [literal(x) for x in value]
    if kind == "object":
        out: Dict[str, Any] = {}
        for key, item in value:
            if key.get("type") != "string":
                raise NotALiteral("an object key that is not a string")
            if key["value"] in out:
                raise NotALiteral("an object with a repeated key")
            out[key["value"]] = literal(item)
        return out
    raise NotALiteral(f"a {kind} term")


def _name(ref: Dict[str, Any]) -> Optional[str]:
    if ref.get("type") != "ref":
        return None
    parts = [p.get("value") for p in ref["value"]]
    return ".".join(parts) if all(isinstance(p, str) for p in parts) else None


def called(tree: Any) -> List[str]:
    """Every name the tree puts in operator position: `f(x)` and the infix forms the parser writes as calls."""
    names = set()

    def walk(node: Any) -> None:
        if isinstance(node, dict):
            head = None
            if node.get("type") == "call" and isinstance(node.get("value"), list) and node["value"]:
                head = node["value"][0]
            elif isinstance(node.get("terms"), list) and node["terms"] and isinstance(node["terms"][0], dict):
                head = node["terms"][0]
            if head is not None and _name(head):
                names.add(_name(head))
            for child in node.values():
                walk(child)
        elif isinstance(node, list):
            for child in node:
                walk(child)

    walk(tree)
    return sorted(names)


def manifest_of(folder: Path) -> Tuple[str, Dict[str, str]]:
    """The manifest's query for its Rego policy, and its map from intervention point to query.

    One example's manifest extends another file beside it. The two are read as
    one where they name different things. Where both name the same policy or
    the same intervention point, which wins is the host's rule and is not
    guessed here: the derivation stops.
    """
    import yaml

    doc = yaml.safe_load((folder / "manifest.yaml").read_text(encoding="utf-8"))
    parts = [yaml.safe_load((folder / base).read_text(encoding="utf-8")) for base in (doc.get("extends") or [])] + [doc]
    policies: Dict[str, Any] = {}
    points: Dict[str, str] = {}
    for part in parts:
        for name, policy in (part.get("policies") or {}).items():
            if name in policies:
                raise SystemExit(f"{folder}: the policy {name} is declared twice across the manifest and what it extends")
            policies[name] = policy
        for name, point in (part.get("intervention_points") or {}).items():
            if isinstance(point, dict) and isinstance(point.get("policy"), dict) and "query" in point["policy"]:
                if name in points:
                    raise SystemExit(f"{folder}: the intervention point {name} is given a query twice across the manifest and what it extends")
                points[name] = point["policy"]["query"]
    rego = [p for p in policies.values() if isinstance(p, dict) and p.get("type") == "rego"]
    if len(rego) != 1 or not points:
        raise SystemExit(f"{folder}: expected one rego policy and at least one intervention point with a query")
    return rego[0]["query"], points


UNDEFINED = re.compile(r"undefined function ([\w.]+)")


def builtins_of(sources: List[Path], engine_builtins: set) -> List[str]:
    """The builtins the policy needs, by the engine's account: what its parser shows called, then what its check asks for."""
    import tempfile

    from emitters.opa import capabilities_for

    used = set()
    for f in sources:
        used.update(called(parse(f)))
    used &= engine_builtins
    with tempfile.TemporaryDirectory() as scratch:
        caps = Path(scratch) / "capabilities.json"
        for _ in range(len(engine_builtins)):
            caps.write_text(json.dumps(capabilities_for(_opa(), sorted(used))))
            done = subprocess.run([_opa(), "check", "--strict", "--capabilities", str(caps), *map(str, sources)], capture_output=True, text=True)
            if done.returncode == 0:
                return sorted(used)
            asked = set(UNDEFINED.findall(done.stdout + done.stderr)) & engine_builtins
            if not asked - used:
                raise SystemExit(f"opa check {sources[0].parent}: {(done.stdout + done.stderr).strip()[:300]}")
            used |= asked
    raise SystemExit(f"{sources[0].parent}: the builtins did not settle")


def policy_of(folder: Path, engine_builtins: set) -> Dict[str, Any]:
    sources = sorted(f for f in (folder / "policy").glob("*.rego") if not f.name.endswith("_test.rego"))
    query, queries = manifest_of(folder)
    return {
        "engine": "opa",
        "rego_version": 1,
        "bundle": {f.name: f.read_text(encoding="utf-8") for f in sources},
        "data": {},
        "query": query,
        "queries": queries,
        "builtins": builtins_of(sources, engine_builtins),
        "strict_builtin_errors": True,
    }


def demo_inputs(folder: Path) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    rows = DEMO_ROW.findall((folder / "demo" / "run_demo.py").read_text(encoding="utf-8"))
    return [{"input": json.loads((folder / "policy_input" / name).read_text(encoding="utf-8")), "label": decision.upper(), "from": f"policy_input/{name}"}
            for _point, name, decision in rows], []


def test_inputs(folder: Path, queries: Dict[str, str]) -> Tuple[List[Dict[str, Any]], List[Dict[str, str]]]:
    kept: List[Dict[str, Any]] = []
    left: List[Dict[str, str]] = []
    for path in sorted((folder / "policy").glob("*_test.rego")):
        tree = parse(path)
        alias = {imp["alias"]: _name(imp["path"]) for imp in tree.get("imports", []) if "alias" in imp}
        for rule in tree.get("rules", []):
            name = rule["head"]["name"]
            if not name.startswith("test_"):
                continue
            where = f"policy/{path.name}::{name}"
            evaluated = [e for e in rule["body"] if e.get("with")]
            wanted = [e["terms"][2]["value"] for e in rule["body"]
                      if isinstance(e.get("terms"), list) and len(e["terms"]) == 3 and _name(e["terms"][0]) == "equal"
                      and _name(e["terms"][1]) == "verdict.decision" and e["terms"][2].get("type") == "string"]
            try:
                if len(evaluated) != 1 or len(evaluated[0]["with"]) != 1 or _name(evaluated[0]["with"][0]["target"]) != "input":
                    raise NotALiteral("not one rule evaluated with one input")
                if len(wanted) != 1:
                    raise NotALiteral("no single decision stated for the verdict")
                item = literal(evaluated[0]["with"][0]["value"])
                target = _name(evaluated[0]["terms"][2]) or ""
                prefix, _, rest = target.partition(".")
                asked = f"{alias[prefix]}.{rest}" if prefix in alias else target
                point = item.get("intervention_point") if isinstance(item, dict) else None
                if point not in queries:
                    raise NotALiteral(f"its input names no intervention point the manifest gives a query for ({point!r})")
                if queries[point] != asked:
                    raise NotALiteral(f"it evaluates {asked}, and the manifest's query at {point} is {queries[point]}")
            except NotALiteral as exc:
                left.append({"test": where, "why": str(exc)})
                continue
            kept.append({"input": item, "label": wanted[0].upper(), "from": where})
    return kept, left


def main() -> int:
    root = Path(os.environ.get("AGT_EXAMPLES_ROOT", ""))
    if not (root / "bank_agent").is_dir():
        raise SystemExit("set AGT_EXAMPLES_ROOT to the examples folder tools/fetch_agt.py prints")
    out = Path(sys.argv[1]) if len(sys.argv) > 1 else HERE
    from dr.canonical import canonical_input

    caps = json.loads(subprocess.run([_opa(), "capabilities", "--current"], capture_output=True, text=True, check=True).stdout)
    engine_builtins = {b["name"] for b in caps["builtins"]}
    sources: Dict[str, Any] = {}
    for name, relative in EXAMPLES:
        folder = root / relative
        policy = policy_of(folder, engine_builtins)
        items, left = demo_inputs(folder) if (folder / "policy_input").is_dir() else test_inputs(folder, policy["queries"])
        (out / f"policy-{name}.json").write_text(json.dumps(policy, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
        rewritten = []
        with open(out / f"inputs-{name}.jsonl", "w", encoding="utf-8") as f:
            for n, item in enumerate(items):
                value = canonical_input(item["input"])
                if json.dumps(value, sort_keys=True) != json.dumps(item["input"], sort_keys=True):
                    rewritten.append(item["from"])
                f.write(json.dumps({"ts": f"2026-11-22T00:{n // 60:02d}:{n % 60:02d}Z", "input": value, "label": item["label"]}, sort_keys=True, ensure_ascii=False) + "\n")
        sources[name] = {
            "example": f"policy-engine/examples/{relative}",
            "inputs": "canonical policy inputs shipped as files" if (folder / "policy_input").is_dir() else "inputs written in the example's Rego tests",
            "decisions": [item["from"] for item in items],
            "left_out": left,
            "written_as_the_digested_value_and_not_as_the_file_writes_it": rewritten,
        }
        print(f"{name}: {len(items)} inputs, {len(left)} tests left out, {len(policy['bundle'])} policy files, {len(policy['queries'])} intervention points, {len(policy['builtins'])} builtins")
    (out / "SOURCES.json").write_text(json.dumps(sources, indent=1, sort_keys=True, ensure_ascii=False) + "\n", encoding="utf-8")
    print(sum(len(s["decisions"]) for s in sources.values()), "inputs in", len(sources), "examples;", sum(len(s["left_out"]) for s in sources.values()), "tests left out")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
