"""The one limit every engine call in a decider runs under.

A decider that starts an engine hands it a policy somebody else wrote. A
reader who replays a record does that on their own machine with a stranger's
policy, and a policy can be written so that the engine never answers. So each
engine call has a limit, after which the engine is stopped.

Two rules, and both are the point:

  The limit is the machine's, never the policy's. It is read from
  $DECIDER_ENGINE_TIMEOUT (seconds) and is 60 without it. Nothing a record
  carries can raise it.

  Reaching it is not a decision. `run` raises EngineTimeout; it never returns
  something a decider could turn into an outcome. An outcome that depended on
  how fast the machine was would be signed by a slow machine and not
  reproduced by a fast one. Raising stops an emitter before the row is
  written, and replay reports a decider that raises as `unknown`, which is
  what a reader who could not finish re-deciding knows.
"""

from __future__ import annotations

import os
import subprocess
from typing import Any, List

# The limit and what reaching it raises are defined once, in dr/child.py, which
# calls a library engine in a child under the same limit. They are named here
# because every decider that starts an engine as a program reads them from here.
from dr.child import DEFAULT_SECONDS, ENV, EngineTimeout, engine_timeout  # noqa: F401


def run(cmd: List[str], **kwargs: Any) -> subprocess.CompletedProcess:
    """subprocess.run with output captured as text, under the limit. The engine is killed when the limit passes."""
    limit = engine_timeout()
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=limit, **kwargs)
    except subprocess.TimeoutExpired:
        what = f"{os.path.basename(cmd[0])} {cmd[1] if len(cmd) > 1 else ''} did not answer within {limit:g} s (${ENV}); nothing was decided"
        raise EngineTimeout(what) from None
