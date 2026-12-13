"""cedar_conformance: Cedar's own conformance corpus as a decision record.

Input: {"test": <path of a test file inside the corpus>, "request": <index>}
Policy: {"corpus": "cedar-integration-tests", "root": <directory>, "files": {<relative path>: "sha256:..."}}

The policy is the corpus: every file a test reads (policies, schema, entities)
is digested into the policy object, so the record's policy_digest identifies
the exact corpus and a replay against a changed corpus is refused. Each input
names one request of one test; the decider loads that test's policies, schema
and entities from the corpus, evaluates the request with the Cedar engine and
reports the decision with the determining policy ids as the reason. Labelled
with the corpus's expected decision, the rows support the benchmark profile
and the verifier recomputes agreement from the rows.

`root` is where the corpus files are; under `vendor/cedar-integration-tests`
for the hand-written tests, and a fetched directory for the generated
corpus (tools/fetch_cedar_drt.py). Only `files` is compared at construction;
`root` is where to look.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

from dr.canonical import digest_obj
from dr.canonical import read_named
from dr import corpus as _corpus
from emitters import _cedar_engine

DECIDER_ID = "cedar-conformance"
CORPUS_ROOT_VARIABLE = "$CEDAR_DRT_ROOT"  # where tools/fetch_cedar_drt.py put the corpus
OUTCOMES = ("ALLOW", "DENY")

try:
    import cedarpy
    from importlib.metadata import version as _version

    DECIDER_VERSION = f"cedarpy-{_version('cedarpy')}"
except ImportError:
    cedarpy = None
    DECIDER_VERSION = "cedarpy-unavailable"


def digest(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def corpus_policy(root: Path, tests, name: str = CORPUS_ROOT_VARIABLE) -> Dict[str, Any]:
    """`root` is where the corpus is on this machine; `name` is what the policy
    records, and it must be one the table in `dr/corpus.py` holds.

    The two were one argument, and what was recorded was `str(root)` -- a path on
    the producer's machine. Every caller then overwrote it with a name on the
    next line, so the literal never reached a committed policy and the asymmetry
    with opa_conformance, which recorded the name, was invisible.""" 
    files: Dict[str, str] = {}
    for t in tests:
        d = json.loads((root / t).read_text())
        for k in ("policies", "schema", "entities"):
            if d.get(k):
                files[d[k]] = digest(root / d[k])
        files[t] = digest(root / t)
    if name not in _corpus.CEDAR_NAMES:
        raise ValueError(f"a policy records a corpus root the table holds, not {name!r}")
    return {"corpus": "cedar-integration-tests", "root": name, "files": dict(sorted(files.items()))}


class Decider:
    def __init__(self, policy: Dict[str, Any]) -> None:
        self._document = policy
        self._seen: Dict[str, str] = {}
        if cedarpy is None:
            raise RuntimeError("cedarpy is not installed; pip install cedarpy")
        if not isinstance(policy, dict) or policy.get("corpus") != "cedar-integration-tests" or not isinstance(policy.get("files"), dict):
            raise ValueError("policy must be {corpus: cedar-integration-tests, root, files}")
        # One lookup, in emitters/_corpus.py, shared with opa_conformance,
        # cedar_lean and tools/rederive.py. Four copies disagreed, and rederive's
        # refused a record this repository ships.
        self.root = _corpus.root_or_raise(policy["root"], _corpus.CEDAR_NAMES)
        # Each name is the record's. One function reads them, beneath the root
        # and with no link at any step. Joining a name to the root gave the name
        # itself when it was absolute, and a FIFO there stopped the verifier.
        differing = _corpus.files_that_differ(self.root, policy["files"])
        if differing:
            raise ValueError(f"the corpus under {self.root} is not the record's policy; {len(differing)} file(s) differ, first {differing[:3]}")
        self._cache: Dict[str, Any] = {}

    def _read(self, rel: str) -> str:
        """A corpus file's text, with the digest of the bytes read kept for enforcing()."""
        # An input names the corpus file its decision is made on, and an input is not the policy: only a
        # file the policy names by digest is read. Otherwise a retained input chose a file on the machine
        # that replays it, and the decision was made on something the policy does not cover.
        if rel not in self._document["files"]:
            raise ValueError(f"the policy does not name corpus file {rel!r}, so no decision is made on it")
        # A name from the policy, under a root the table resolved: no link at
        # any step, and the bound applies.
        raw = read_named(self.root, rel)
        self._seen[rel] = "sha256:" + hashlib.sha256(raw).hexdigest()
        return raw.decode("utf-8")

    def _load(self, test: str):
        if test not in self._cache:
            d = json.loads(self._read(test))
            ptxt = self._read(d["policies"])
            policies = _cedar_engine.policies_from_json_str(ptxt) if d["policies"].endswith((".json", ".cedarjson")) else ptxt
            stxt = self._read(d["schema"]) if d.get("schema") else None
            schema = json.loads(stxt) if stxt is not None and d["schema"].endswith(".json") else stxt
            entities = json.loads(self._read(d["entities"]))
            self._cache[test] = (d, policies, schema, entities)
        return self._cache[test]

    def enforcing(self) -> str:
        """The policy this decider decided under, from what it read. The policy names
        each corpus file by digest, and a file is read when a decision first needs
        it, which is after construction checked it. So the statement is the
        document with every file this decider has read named by the digest of the
        bytes it read. A file that changed between the check and the read gives
        another digest, as does a file the policy does not name, and the gate
        refuses the row."""
        return digest_obj({**self._document, "files": {**self._document["files"], **self._seen}})

    def decide(self, item: Any) -> Tuple[str, Optional[str], Optional[Dict[str, Any]]]:
        if not isinstance(item, dict) or not isinstance(item.get("test"), str) or not isinstance(item.get("request"), int):
            raise ValueError("input must be {test, request}")
        d, policies, schema, entities = self._load(item["test"])
        r = d["requests"][item["request"]]
        request = {"principal": r["principal"], "action": r["action"], "resource": r["resource"], "context": r.get("context", {})}
        # In a child, under the machine's limit (emitters/_cedar_engine.py). Bindings
        # before cedarpy 4.12 take only the string form of an entity uid; the child
        # retries in that form, because this corpus is replayed under those too.
        res = _cedar_engine.is_authorized(request, policies, entities, schema, text_uids_for_old_bindings=True)
        decision = res["decision"]
        reasons = res["reasons"]
        errors = [e[:120] for e in res["errors"]]
        ext = {"expected_reason": sorted(r.get("reason", [])), "expected_errors": len(r.get("errors", [])), "errors": errors, "description": r.get("description", "")[:80]}
        if decision.endswith("Allow"):
            return "ALLOW", "+".join(reasons) if reasons else "allow", ext
        if decision.endswith("Deny"):
            return "DENY", "+".join(reasons) if reasons else "no-policy-permits", ext
        return "DENY", "request-invalid", ext


if __name__ == "__main__":
    from emitters._cli import run_emitter

    sys.exit(run_emitter(sys.modules[__name__]))
