"""Everything a tool in the reader-run set writes to stdout or stderr.

A record's strings reach a reader through these tools' output. A name, a path, a
decider id, a receipt timestamp, an attestation's arrival, a prior record's
payload hash, a policy's canonicalise field, a conformance result's reason: each
was printed as the tool's own line at some point, and five adversarial passes
found them one field at a time, because each site decided for itself whether to
escape.

So there are four functions and no other way out:

- `line` for one line. It escapes, and a line terminator is one of the things it
  escapes: a line is one line whatever a document put in it.
- `lines` for several lines the tool holds as a list. Each item is one `line`.
- `block` for a block of this repository's own text, which carries nothing a
  document wrote, and goes through here anyway so that `print` can be absent
  from the set entirely. A test holds that it is only ever given a constant.
- `document` for a JSON document, which `json.dumps` already escapes.

A tool that writes several lines keeps them as a list and hands the list to
`lines`. It does not join them and pass the text to `line`: once a document's
string is inside the text, its line terminator and the tool's own are the same
character, and no function can tell them apart afterwards. `line` split its
text on that character for one day, and `tools/rederive.py` then wrote a line
reading `VERDICT: ESTABLISHED` out of a record's ledger name.

Byte-identical on honest output. `one_line` escapes control characters and the
Unicode line and direction marks listed beside it, and measured over this tree,
no honest detail contains one of those, so the 250+ frozen reports in
tests/test_assurance.py and every captured transcript are unchanged.
"""

from __future__ import annotations

import json
import sys
from typing import Any, Iterable, Optional, TextIO

from .canonical import one_line


def line(*parts: Any, to: Optional[TextIO] = None, end: str = "\n") -> None:
    """One line, escaped. The parts are joined with a space, as `print` does.

    Use this wherever any part of the text could have come from a document, which
    is most places: a name, an id, a path, a reason, a timestamp, a digest the
    document states. A line terminator in the text is escaped like any other
    control character, so what this writes is one line.
    """
    text = " ".join("" if p is None else str(p) for p in parts)
    (to or sys.stdout).write(one_line(text) + end)


def lines(items: Iterable[Any], to: Optional[TextIO] = None) -> None:
    """Several lines, each one a `line`. The tool's own line structure is the
    list; nothing inside an item can add to it."""
    for item in items:
        line(item, to=to)


def block(text: str = "", to: Optional[TextIO] = None, end: str = "\n") -> None:
    """A block of this repository's own text, written as it is.

    Nothing a document wrote reaches here, so there is nothing to escape; the
    reason to pass through this module is that `print` is then absent from the
    set and a test can say so without a list of exceptions. If what you are
    writing has a document's string in it, it is a `line`.
    """
    (to or sys.stdout).write(text + end)


def document(obj: Any, to: Optional[TextIO] = None, indent: Optional[int] = None,
             sort_keys: bool = False) -> None:
    """A JSON document. `json.dumps` escapes control characters itself."""
    (to or sys.stdout).write(json.dumps(obj, indent=indent, sort_keys=sort_keys) + "\n")
