"""Where a conformance corpus is, from the name a record's policy gives.

A conformance record's policy names its corpus root. The name is looked up in
the table below and is never used as a path: the record supplies a name and the
reader's code supplies the location, so nothing a record writes reaches the file
system as a path of its own.

Why one function. The lookup was written four times, in
`emitters/cedar_conformance.py`, `emitters/opa_conformance.py`,
`emitters/cedar_lean.py` and `tools/rederive.py`, with nothing comparing them,
and they disagreed. `rederive` admitted only the two variables, so
`tools/rederive.py examples/cedar/out/conformance-handwritten` exited 2 on a
record this repository ships while `dr.verify --replay` over the same record
reported ESTABLISHED at exit 0: one record, two tools, opposite answers. That is
the defect class this repository is organised around, in the fix for it.

`tools/corpus_coverage.py` is not here. It takes `--corpus` from the reader's own
command line, so the root is the reader's and not a name a record gave.

It lives in `dr/` and not beside the deciders because `tools/rederive.py`
refuses to import `emitters` at all: the producer's decision code must not be in
the re-derivation trust path, which `BLOCKED_PREFIXES` enforces. The first
version of this module sat beside the deciders, and re-derivation stopped with
ProducerCodeBlocked, which is the guard doing its job.
"""

from __future__ import annotations

import hashlib
import os
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .canonical import NotAFileOfItsOwn, read_named

HERE = Path(__file__).resolve().parents[1]

#: The only names a policy may give. A name resolved from an environment
#: variable is the reader's; the vendored one is computed from this module's own
#: location, so it does not depend on where the tool was run from.
CEDAR_DRT = "$CEDAR_DRT_ROOT"
OPA_TESTDATA = "$OPA_TESTDATA_ROOT"
VENDORED_CEDAR = "vendor/cedar-integration-tests"

#: Which names each corpus accepts. The Cedar corpus is vendored here as well as
#: fetchable, and the OPA corpus is not.
CEDAR_NAMES = (CEDAR_DRT, VENDORED_CEDAR)
OPA_NAMES = (OPA_TESTDATA,)

#: By the corpus the policy names. A corpus that is not here has no set of
#: allowed names, and a caller must refuse rather than pick one: picking the
#: OPA names for a policy with no corpus key produced a refusal that named a
#: corpus the policy had not mentioned.
NAMES_BY_CORPUS = {
    "cedar-integration-tests": CEDAR_NAMES,
    "opa-test-cases": OPA_NAMES,
}


def resolve(name, allowed) -> Tuple[Optional[Path], str]:
    """`(root, "")` for a name this corpus accepts, or `(None, reason)`.

    The reason is for a reader, and it names what was given and what is allowed.
    It does not print the value of any environment variable: a policy that could
    name a variable would otherwise have had this machine read it and show it.
    """
    if not isinstance(name, str) or not name:
        return None, "policy.root is not a name"
    if name not in allowed:
        return None, (f"the record's policy names its corpus root as {name!r}; "
                      f"this corpus is read under {' or '.join(allowed)}, because "
                      "a record names a corpus and not a path on this machine")
    if name == VENDORED_CEDAR:
        # From this module's own location, not from the working directory, so
        # the same record resolves the same way wherever the tool is run.
        root = HERE / VENDORED_CEDAR
        if not root.is_dir():
            return None, (f"the record's policy names {name}, which this tree "
                          "does not carry")
        return root, ""
    value = os.environ.get(name[1:], "")
    if not value:
        # The wording is the one tools/rederive.py printed and
        # experiments/rederivability/RESULTS.md captured. A shorter message
        # drifted that document, and it was the more useful of the two anyway:
        # it says what to do about it.
        return None, (f"the record's policy names its corpus as {name} and does "
                      f"not carry it; set {name[1:]} to a checkout whose files "
                      "match the 1200+ digests in the policy")
    root = Path(value)
    if not root.is_absolute():
        root = HERE / root
    if not root.is_dir():
        return None, f"{name} is set and is not a directory"
    return root, ""


def root_or_raise(name, allowed) -> Path:
    """`resolve`, as a ValueError. For the deciders, whose callers report a
    refusal as the record's defect."""
    root, why = resolve(name, allowed)
    if root is None:
        raise ValueError(why)
    return root


def files_that_differ(root: Path, files: Dict[str, Any]) -> List[str]:
    """The names in a policy's `files` whose bytes under `root` are not the
    digest the policy gives for them. A name the corpus does not hold differs.

    Each name is the record's, so each is read through `read_named`: beneath
    the root with no link at any step, a regular file, and to the reader's
    bound. A name that is absolute, climbs, goes through a link or is not a
    regular file raises, as the record's defect, before anything is read.

    Why this is here. The three conformance deciders each checked the corpus in
    their constructor with `(root / name).exists()` and a digest of
    `(root / name).read_bytes()`. The root had been made a name the table
    holds; the names under it had not been looked at, and `root / name` with an
    absolute name is the absolute name. Measured on 28 November 2026 with
    `dr.verify --replay emitters.cedar_conformance` and the OPA one, on records
    whose policy names one file: named as a FIFO elsewhere, the verifier did
    not return and was stopped at 15 seconds; named as `/dev/zero`, it read
    until memory ran out; named as a file elsewhere with its true digest, the
    file was read and the digest confirmed.
    """
    differing = []
    for name, want in files.items():
        try:
            raw = read_named(root, name)
        except NotAFileOfItsOwn as exc:
            if isinstance(exc.__cause__, FileNotFoundError):
                differing.append(name)   # the corpus in hand does not hold it
                continue
            raise
        if "sha256:" + hashlib.sha256(raw).hexdigest() != want:
            differing.append(name)
    return differing
