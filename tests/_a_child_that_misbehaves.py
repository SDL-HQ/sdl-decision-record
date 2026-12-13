"""A stand-in for an engine, served by dr/child.py in tests: it answers, ends, stalls, raises, and talks out of turn."""
import os
import signal
import sys
import time

from dr import child


def _garbage():
    sys.__stdout__.write("not an answer\n")
    sys.__stdout__.flush()
    time.sleep(30)


def _chatty(value):
    print("a handler that prints")
    return value


def _raise(text):
    raise KeyError(text) if text == "key" else ValueError(text)


def serve():
    child.serve({
        "echo": lambda value: value,
        "pid": lambda: os.getpid(),
        "signal": lambda: os.kill(os.getpid(), signal.SIGSEGV),
        "exit": lambda code: os._exit(code),
        "sleep": lambda seconds: time.sleep(seconds),
        "raise": _raise,
        "garbage": _garbage,
        "chatty": _chatty,
    })
