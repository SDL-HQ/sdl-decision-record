"""An engine called in a process of its own, under the machine's limit.

Why this exists. A reader who replays a record hands a stranger's policy to an
engine on their own machine. An engine that is a program is started as a child
and stopped at the limit (`emitters/_limits.py`). An engine that is a library
was called inside the reader's own process, and a library that overruns its
stack does not raise: the process ends. A Cedar policy with a few hundred
nested parentheses ended `dr.verify --replay emitters.cedar` with a
segmentation fault and nothing printed, where the specification says a decider
that cannot finish reads as `replay unknown`.

So a library engine is called in a child too. This module is the transport and
nothing else: it knows no engine. The caller names a module whose `serve()`
answers requests, and that module holds what it does with the engine.

Three ways a call ends without an answer, and none of them is a decision:

  EngineTimeout   the child did not answer within the limit and was stopped
  EngineDied      the child ended, or said something that is not an answer
  EngineRaised    the engine raised; `kind` is the exception's type name and
                  the message is the exception's own text

The first two say nothing was decided and must reach the caller's caller. The
third is the engine's own refusal of what it was given, and a decider may have
a reason for it (`request-invalid`).

The limit is the machine's, never the policy's. It is read from
$DECIDER_ENGINE_TIMEOUT (seconds) and is 60 without it. Nothing a record
carries can raise it.
"""

from __future__ import annotations

import json
import os
import signal
import subprocess
import sys
import threading
from typing import Any, Callable, Dict, Optional

ENV = "DECIDER_ENGINE_TIMEOUT"
DEFAULT_SECONDS = 60.0


class EngineTimeout(RuntimeError):
    """The engine did not answer within the limit. Nothing was decided."""


class EngineDied(RuntimeError):
    """The engine's process ended without answering. Nothing was decided."""


class EngineRaised(RuntimeError):
    """The engine raised. The message is the exception's own text."""

    def __init__(self, kind: str, message: str) -> None:
        super().__init__(message)
        self.kind = kind


def raised_as(exc: BaseException) -> str:
    """The type name to write down for an exception a decider raised.

    Tools that count what an engine raised write the exception's type beside
    its text, and what they wrote before the engine moved into a child was the
    engine's own type (`ValueError`). Seen from the parent, every exception the
    engine raises is an `EngineRaised`. This gives back the engine's own name,
    so a count taken through the child reads as one taken without it.
    """
    return exc.kind if isinstance(exc, EngineRaised) else type(exc).__name__


def engine_timeout() -> float:
    raw = os.environ.get(ENV)
    if raw is None or raw == "":
        return DEFAULT_SECONDS
    try:
        seconds = float(raw)
    except ValueError:
        raise ValueError(f"${ENV} must be a number of seconds, not {raw!r}")
    if not seconds > 0:
        raise ValueError(f"${ENV} must be greater than zero, not {raw!r}")
    return seconds


def _how_it_ended(code: Optional[int]) -> str:
    if code is None:
        return "it is still running"
    if code < 0:
        try:
            return f"ended by {signal.Signals(-code).name}"
        except ValueError:
            return f"ended by signal {-code}"
    return f"exit {code}"


#: What the child runs. It takes the parent's import path, so the engine the
#: child loads is the one the parent would have loaded, and nothing else is
#: read from the command line.
_BOOTSTRAP = "import sys, json, importlib; sys.path[:] = json.loads(sys.argv[1]); importlib.import_module(sys.argv[2]).serve()"


class Child:
    """One child process serving one module's `serve()`. Started at the first
    call and kept, because starting an interpreter and loading an engine for
    each of forty thousand corpus requests is an hour."""

    def __init__(self, module: str, what: str) -> None:
        self.module = module
        self.what = what
        self._proc: Optional[subprocess.Popen] = None

    def _start(self) -> subprocess.Popen:
        return subprocess.Popen(
            [sys.executable, "-c", _BOOTSTRAP, json.dumps(sys.path), self.module],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
            text=True, encoding="utf-8",
        )

    def close(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None:
            return
        try:
            proc.kill()
        except OSError:
            pass
        for stream in (proc.stdin, proc.stdout):
            try:
                stream.close()
            except OSError:
                pass
        proc.wait()

    def call(self, op: str, **args: Any) -> Any:
        """One request, one answer. A child that ends is not restarted inside the
        call: the next call starts another, and this one raises."""
        limit = engine_timeout()
        if self._proc is None or self._proc.poll() is not None:
            self.close()
            self._proc = self._start()
        proc = self._proc
        stopped = []

        def stop() -> None:
            stopped.append(True)
            try:
                proc.kill()
            except OSError:
                pass

        timer = threading.Timer(limit, stop)
        timer.daemon = True
        timer.start()
        try:
            try:
                proc.stdin.write(json.dumps({"op": op, "args": args}) + "\n")
                proc.stdin.flush()
                answer = proc.stdout.readline()
            except (BrokenPipeError, OSError, ValueError):
                answer = ""
        finally:
            timer.cancel()
        if stopped:
            self.close()
            raise EngineTimeout(f"{self.what} did not answer within {limit:g} s (${ENV}); nothing was decided")
        if not answer.endswith("\n"):
            try:
                code = proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                code = None
            self.close()
            raise EngineDied(f"{self.what} ended without answering ({_how_it_ended(code)}); nothing was decided")
        try:
            reply = json.loads(answer)
            if "raised" in reply:
                kind, message = reply["raised"]
                raised = EngineRaised(str(kind), str(message))
            else:
                raised, result = None, reply["ok"]
        except (ValueError, KeyError, TypeError):
            self.close()
            raise EngineDied(f"{self.what} answered with something that is not an answer; nothing was decided") from None
        if raised is not None:
            raise raised
        return result


def serve(handlers: Dict[str, Callable[..., Any]]) -> None:
    """The child's side. One JSON object per line in, one per line out, until the
    parent closes the pipe. An exception from a handler is an answer: the engine
    raised, and the parent is told its type and text."""
    out = sys.stdout
    # Nothing a handler prints may reach the pipe the answers go down.
    sys.stdout = sys.stderr
    for raw in sys.stdin:
        try:
            message = json.loads(raw)
            reply = {"ok": handlers[message["op"]](**message["args"])}
        except Exception as exc:  # noqa: BLE001 — every exception is the answer to this request
            reply = {"raised": [type(exc).__name__, str(exc)]}
        out.write(json.dumps(reply) + "\n")
        out.flush()
