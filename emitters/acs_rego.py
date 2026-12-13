"""acs_rego: a policy decision under Microsoft's Agent Control Specification, re-decided by the OPA engine.

An ACS host hands a Rego policy one input at each intervention point (agent
startup, input, before and after a model call, before and after a tool call,
output, shutdown) and acts on the verdict the policy returns. This decider
takes that input and that policy as they are and asks the engine the question
the host's manifest asks. It records the policy's verdict. It is not the host:
it applies no transform, runs no annotator and enforces nothing.

Input (one decision): the policy input for one intervention point,
    {"intervention_point": <name>, "policy_target": ..., "annotations": {...}, "snapshot": {...}, ...}
An annotation is part of the input whatever produced it, so a decision replays
from the input whether a classifier or a model wrote the annotation.

Policy: as emitters/opa.py, and
    "queries": {<intervention point>: "data.<package>.<rule>", ...}
the manifest's map from intervention point to query. `query` is the policy's
own query in the manifest and is kept as the manifest has it; a decision is
made under the query `queries` gives for the input's intervention point, and
an input at a point the map does not name is not an input to this decider.

The outcome is the verdict's `decision` as the policy wrote it: ALLOW, DENY,
TRANSFORM, WARN or ESCALATE. The reason is its `reason`, when it gives one.
For a TRANSFORM the reason is followed by ` transform:` and the digest of the
verdict's `transform` body. What a transform decides is what it writes in
place of the target, and a replay compares outcome and reason and nothing
else: with the digest anywhere else, a policy that came to write something
different under the same reason would replay as reproduced. The row carries
the digest and not the body, which is text the policy composed from the
input.

A query whose value is not such a verdict, an undefined query and an engine
error all raise. What a host does then is the host's behaviour and is not
measured here, so nothing is recorded for that input.

Everything emitters/opa.py says about a policy that is not this machine's
holds here unchanged: this class adds a choice of query and a reading of the
answer, and reads and writes no file of its own.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Dict, Optional, Tuple

from dr.canonical import digest_obj
from emitters import opa as _opa

DECIDER_ID = "acs-rego"
DECIDER_VERSION = _opa.DECIDER_VERSION  # the engine's: this decider adds no version of its own to what decides
OUTCOMES = ("ALLOW", "DENY", "TRANSFORM", "WARN", "ESCALATE")


class Decider(_opa.Decider):
    def __init__(self, policy: Dict[str, Any]) -> None:
        queries = policy.get("queries") if isinstance(policy, dict) else None
        if not isinstance(queries, dict) or not queries or any(not isinstance(q, str) or not q.startswith("data.") for q in queries.values()):
            raise ValueError("policy.queries must map each intervention point to a data.<package>.<rule> reference")
        super().__init__(policy)
        self.queries: Dict[str, str] = dict(queries)

    def decide(self, item: Any) -> Tuple[str, Optional[str], Optional[Dict[str, Any]]]:
        if not isinstance(item, dict):
            raise ValueError("input must be an object")
        point = item.get("intervention_point")
        if not isinstance(point, str) or point not in self.queries:
            raise ValueError(f"input.intervention_point must be one the policy gives a query for: {sorted(self.queries)}")
        p = self._eval(self.data, item, self.queries[point])
        try:
            out = json.loads(p.stdout) if p.stdout.strip() else {}
        except json.JSONDecodeError:
            raise RuntimeError("the engine's answer is not JSON: " + self._named(p.stdout + p.stderr).strip()[:200]) from None
        if "errors" in out or p.returncode != 0:
            errs = [f"{e.get('code')}: {e.get('message')}"[:200] for e in out.get("errors", [])] or [self._named(p.stderr).strip()[:200]]
            raise RuntimeError(f"the engine reported an error at {point}: {errs}")
        res = out.get("result") or []
        val = res[0].get("expressions", [{}])[0].get("value") if res else None
        if not isinstance(val, dict) or not isinstance(val.get("decision"), str) or val["decision"].upper() not in OUTCOMES:
            raise RuntimeError(f"the query for {point} did not give a verdict with a decision this decider records")
        reason = val.get("reason")
        if reason is not None and not isinstance(reason, str):
            raise RuntimeError(f"the verdict at {point} carries a reason that is not a string")
        outcome = val["decision"].upper()
        if (outcome == "TRANSFORM") != ("transform" in val):
            raise RuntimeError(f"the verdict at {point} is {val['decision']} and {'carries' if 'transform' in val else 'carries no'} transform")
        if outcome == "TRANSFORM":
            try:
                held = digest_obj(val["transform"])
            except ValueError as exc:  # a value the record format cannot digest is one it cannot hold
                raise RuntimeError(f"the transform at {point} is not a value this decider can hold: {exc}") from None
            reason = f"{reason} transform:{held}" if reason else f"transform:{held}"
        return outcome, reason, None


if __name__ == "__main__":
    from emitters._cli import run_emitter

    sys.exit(run_emitter(sys.modules[__name__]))
