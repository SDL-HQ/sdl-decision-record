"""What a command does with a command line it could not read, and with an exit.

Two rules, and both are about not saying something untrue with an exit code.

**A usage error is never a verdict.** argparse exits 2 on a usage error, and 2
is FAILED in `dr.verify` and in `tools/verify_arrival.py`. A command line this
tool could not read judged nothing, so it exits 3, which is the code for a fault
on our side. Measured with a required argument missing: `dr.verify` already
exited 3, while `verify_arrival`, `rederive` and `corpus_coverage` exited 2, so
a script reading one of those as FAILED could have been reading a mistyped
command.

**An exit carries a number the tool's own table defines.** `raise
SystemExit("<message>")` prints the message and exits 1, whatever 1 means in
that tool. Measured: `tools/rederive.py --steps <a record it refuses>` exited 1,
which is its code for "the re-derivation differs", on a record it never
re-derived. The message goes to stderr and the code comes from the table.
"""

from __future__ import annotations

import argparse
import sys
from typing import NoReturn
from .output import block, document, line

#: A fault on our side: the command line, not the document. Every tool in the
#: reader-run set uses this for a usage error.
USAGE_ERROR = 3


class Parser(argparse.ArgumentParser):
    """An ArgumentParser whose usage error exits `USAGE_ERROR`."""

    def error(self, message: str) -> NoReturn:  # type: ignore[override]
        self.print_usage(sys.stderr)
        line(f'{self.prog}: error: {message} -- nothing was judged', to=sys.stderr)
        raise SystemExit(USAGE_ERROR)


def refuse(message: str, code: int) -> NoReturn:
    """Print `message` to stderr and exit `code`.

    In place of `raise SystemExit(message)`, which prints to stderr and exits 1:
    the caller states which of its own codes this is, so a refusal cannot borrow
    the meaning of another outcome.
    """
    line(message, to=sys.stderr)
    raise SystemExit(code)


#: What a small script's own code raises when the files it was given are not
#: what it needs: the document's defect, a missing member, the wrong shape, or
#: a document nested past the interpreter's limit. RecursionError is a
#: RuntimeError and not a ValueError, so it is named.
NOT_READ = (ValueError, KeyError, TypeError, IndexError, AttributeError, RecursionError)


def run(main, code: int, nothing: str) -> NoReturn:
    """Call `main()` and exit with what it returns; a file it could not use ends
    in one line on stderr and `code`.

    For the scripts in the set that have no outcomes of their own beyond "it
    ran". Without this each ended in a traceback at exit 1 on a record whose
    ledger was a link or a FIFO, and in `tools/check_canonical_identity.py`
    exit 1 already means "an object differs". `nothing` says what did not
    happen, in the tool's own words: "nothing was compared".
    """
    from .canonical import ReaderDeclined

    try:
        result = main()
    except ReaderDeclined as exc:
        refuse(f"not read: {exc}; {nothing}", code)
    except NOT_READ as exc:
        refuse(f"not read: {type(exc).__name__}: {exc}; {nothing}", code)
    exit_code = result if isinstance(result, int) else 0
    raise SystemExit(exit_code)
