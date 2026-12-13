"""The Cedar engine, called in a process of its own.

`cedarpy` is the Rust engine behind Python bindings, so calling it is calling
into a library, and it was called inside the process that held the reader's
verifier. A policy with a few hundred nested parentheses overruns the engine's
stack and the process ends: no exception, no report, exit by signal. An entity
whose parents run ten thousand deep does the same. Both come from the record a
reader was given, or from a caller's request, and neither is this machine's to
trust.

So every call that hands the engine a policy, a schema, entities or a request
goes through here, to a child (`dr/child.py`) under the machine's limit. What
the child cannot answer is not a decision:

  dr.child.EngineTimeout, dr.child.EngineDied   nothing was decided; an emitter
        stops before the row is written, and replay reads `unknown`
  dr.child.EngineRaised   the engine refused what it was given, with its own
        message; a decider has a reason for that

The child keeps nothing between calls, so one child serves every decider in
the process.
"""

from __future__ import annotations

import json
from typing import Any, Dict, List, Optional

from dr import child as _child

_ENGINE = _child.Child("emitters._cedar_engine", "the Cedar engine (cedarpy)")


def validate_policies(policies: str, schema: Any) -> Dict[str, Any]:
    """{"passed": bool, "errors": [str, ...]}"""
    return _ENGINE.call("validate", policies=policies, schema=schema)


def is_authorized(request: Dict[str, Any], policies: str, entities: List[Any], schema: Optional[Any], *, text_uids_for_old_bindings: bool = False) -> Dict[str, Any]:
    """{"decision": str, "reasons": [policy id, ...], "errors": [str, ...]}, each as the engine gave it.

    `text_uids_for_old_bindings`: bindings before cedarpy 4.12 take only the
    string form of an entity uid and raise TypeError on the other. A caller that
    replays one corpus under several releases of the engine asks for the retry;
    a caller that does not gets the TypeError as the engine's refusal."""
    return _ENGINE.call("authorize", request=request, policies=policies, entities=entities, schema=schema, retry=text_uids_for_old_bindings)


def policies_from_json_str(text: str) -> str:
    return _ENGINE.call("from_json", text=text)


# --- the child's side --------------------------------------------------------
def _as_text_uids(request: Dict[str, Any]) -> Dict[str, Any]:
    return {k: (f'{v["type"]}::{json.dumps(v["id"])}' if k != "context" and isinstance(v, dict) else v) for k, v in request.items()}


def authorize_with(cedarpy: Any, request: Dict[str, Any], policies: str, entities: List[Any], schema: Optional[Any], retry: bool) -> Dict[str, Any]:
    try:
        res = cedarpy.is_authorized(request, policies, entities, schema)
    except TypeError:
        if not retry:
            raise
        res = cedarpy.is_authorized(_as_text_uids(request), policies, entities, schema)
    return {"decision": str(res.decision), "reasons": sorted(res.diagnostics.reasons), "errors": [str(e) for e in res.diagnostics.errors]}


def serve() -> None:
    import cedarpy

    def validate(policies: str, schema: Any) -> Dict[str, Any]:
        v = cedarpy.validate_policies(policies, schema)
        return {"passed": bool(v.validation_passed), "errors": [str(e) for e in v.errors]}

    _child.serve({
        "validate": validate,
        "authorize": lambda request, policies, entities, schema, retry: authorize_with(cedarpy, request, policies, entities, schema, retry),
        "from_json": lambda text: cedarpy.policies_from_json_str(text),
    })
