"""The published Cedar engine, driven directly, in a process of its own.

For the tools that read a record without the producer's code: `tools/rederive.py`
rebuilds each request itself and asks the engine, and `tools/corpus_coverage.py`
asks the engine to parse a record's policy. Neither may import `emitters`, so
neither can use the emitters' way of calling the engine, and this is theirs.

It is in a child for the same reason as there (`dr/child.py`). The engine is a
library; a policy from a record can end the process that calls it, and the
process that called it was the reader's.

What comes back is what the engine said, unmapped: the caller decides what an
outcome and a reason are. A child that ended or did not answer raises
`dr.child.EngineDied` or `dr.child.EngineTimeout`, and nothing was decided.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

from dr import child as _child

_ENGINE = _child.Child("tools.cedar_direct", "the Cedar engine (cedarpy)")


def is_authorized(request: Dict[str, Any], policies: str, entities: List[Any], schema: Optional[Any]) -> Dict[str, Any]:
    """{"decision": str, "reasons": [policy id, ...], "errors": [str, ...]}"""
    return _ENGINE.call("authorize", request=request, policies=policies, entities=entities, schema=schema)


def policies_from_json_str(text: str) -> str:
    return _ENGINE.call("from_json", text=text)


def policies_to_json_str(text: str) -> str:
    return _ENGINE.call("to_json", text=text)


def serve() -> None:
    import cedarpy

    def authorize(request: Dict[str, Any], policies: str, entities: List[Any], schema: Optional[Any]) -> Dict[str, Any]:
        res = cedarpy.is_authorized(request, policies, entities, schema)
        return {"decision": str(res.decision), "reasons": sorted(res.diagnostics.reasons), "errors": [str(e) for e in res.diagnostics.errors]}

    _child.serve({
        "authorize": authorize,
        "from_json": lambda text: cedarpy.policies_from_json_str(text),
        "to_json": lambda text: cedarpy.policies_to_json_str(text),
    })
