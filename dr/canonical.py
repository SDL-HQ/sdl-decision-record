"""Canonical bytes and digests. Everything hashed or signed goes through here.

One encoding, stated once: RFC 8785 (JSON Canonicalization Scheme), which is
UTF-8 JSON with no whitespace, object members sorted by the UTF-16 code units
of their names, numbers rendered as ECMAScript renders them, and non-ASCII
left as the characters themselves. A verifier rebuilds these bytes from the
parsed object, so reformatting a file on disk changes nothing and changing a
value changes everything.

``legacy_sorted_json_bytes`` is ``json.dumps(sort_keys=True,
separators=(",", ":"), ensure_ascii=False)``, the format's first encoding.
It agrees with RFC 8785 on every document this repository carries (ASCII
member names, integers, strings, booleans, null) and disagrees on two things
none of them contains: member names outside the Basic Multilingual Plane,
which Python sorts by code point and JCS sorts by UTF-16 code unit, and
floating-point numbers, which Python renders as ``repr`` and JCS as ECMAScript
``Number::toString``. It is kept so that the agreement can be re-checked:
every record, row, input and receipt under ``examples/`` digests identically
under both functions, and a test holds it.

What is rejected rather than canonicalised: NaN and infinities (RFC 8785
§3.2.2.3 has no representation for them), non-string member names, and
strings containing lone surrogates (they cannot be encoded as UTF-8).
"""

from __future__ import annotations

import errno
import io
import os
import re
import secrets
import stat
from pathlib import PurePosixPath
import hashlib
import json
import math
from decimal import Decimal
from typing import Any

DIGEST_PREFIX = "sha256:"

# The largest integer magnitude an IEEE 754 double represents exactly. RFC 8785
# numbers are doubles; an int beyond this is rendered the way ECMAScript would
# render the double nearest to it.
_MAX_SAFE_INTEGER = 2**53

_ESCAPES = {
    '"': '\\"',
    "\\": "\\\\",
    "\b": "\\b",
    "\f": "\\f",
    "\n": "\\n",
    "\r": "\\r",
    "\t": "\\t",
}


class NotCanonicalisable(ValueError):
    """The object has no RFC 8785 serialisation."""


def _string(s: str) -> str:
    out = ['"']
    for ch in s:
        esc = _ESCAPES.get(ch)
        if esc is not None:
            out.append(esc)
        elif ord(ch) < 0x20:
            out.append(f"\\u{ord(ch):04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _number_from_decimal_digits(negative: bool, digits: str, point: int) -> str:
    """ECMAScript Number::toString over the shortest round-trip digits.

    ``digits`` are the significant decimal digits with no leading zeros and
    ``point`` is the position of the decimal point relative to them, so the
    value is 0.<digits> * 10**point. Follows ECMA-262 Number::toString steps
    for k (digit count) and n (point).
    """
    k = len(digits)
    n = point
    if k <= n <= 21:
        body = digits + "0" * (n - k)
    elif 0 < n <= 21:
        body = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        body = "0." + "0" * (-n) + digits
    else:
        e = n - 1
        sign = "+" if e >= 0 else "-"
        mant = digits[0] if k == 1 else digits[0] + "." + digits[1:]
        body = f"{mant}e{sign}{abs(e)}"
    return ("-" + body) if negative else body


def _float(x: float) -> str:
    if math.isnan(x) or math.isinf(x):
        raise NotCanonicalisable("NaN and infinities have no RFC 8785 representation")
    if x == 0:
        return "0"  # ECMAScript renders -0 as "0"
    d = Decimal(repr(x))  # repr is the shortest round-trip form, as in ECMAScript
    sign, mantissa, exponent = d.as_tuple()
    digits = "".join(str(i) for i in mantissa).lstrip("0") or "0"
    stripped = digits.rstrip("0")
    exponent += len(digits) - len(stripped)
    digits = stripped
    return _number_from_decimal_digits(bool(sign), digits, exponent + len(digits))


def _int(i: int) -> str:
    if -_MAX_SAFE_INTEGER <= i <= _MAX_SAFE_INTEGER:
        return str(i)
    try:
        return _float(float(i))
    except OverflowError:  # an integer past a double's range has no RFC 8785 rendering
        raise NotCanonicalisable(f"the integer {str(i)[:24]}… ({len(str(abs(i)))} digits) is past a double's range and has no RFC 8785 representation") from None


def _serialise(obj: Any, out: list) -> None:
    if obj is None:
        out.append("null")
    elif obj is True:
        out.append("true")
    elif obj is False:
        out.append("false")
    elif isinstance(obj, int):
        out.append(_int(obj))
    elif isinstance(obj, float):
        out.append(_float(obj))
    elif isinstance(obj, str):
        out.append(_string(obj))
    elif isinstance(obj, (list, tuple)):
        out.append("[")
        for i, item in enumerate(obj):
            if i:
                out.append(",")
            _serialise(item, out)
        out.append("]")
    elif isinstance(obj, dict):
        for k in obj:
            if not isinstance(k, str):
                raise NotCanonicalisable(f"object member names must be strings, got {type(k).__name__}")
        out.append("{")
        for i, k in enumerate(sorted(obj, key=lambda s: s.encode("utf-16-be"))):
            if i:
                out.append(",")
            out.append(_string(k))
            out.append(":")
            _serialise(obj[k], out)
        out.append("}")
    else:
        raise NotCanonicalisable(f"no JSON representation for {type(obj).__name__}")


def canonical_bytes(obj: Any) -> bytes:
    out: list = []
    _serialise(obj, out)
    try:
        return "".join(out).encode("utf-8")
    except UnicodeEncodeError as exc:  # lone surrogates
        raise NotCanonicalisable(str(exc)) from exc


class NotJSON(ValueError):
    """Text Python's json module accepts and the canonical form cannot render,
    or that two readers can read differently: the bare constants NaN, Infinity
    and -Infinity, which RFC 8259 does not allow; numbers past a double's range
    (`1e400`, or an integer written out in more digits than a double holds);
    lone surrogates; and duplicate member names — the last three allowed by
    RFC 8259's grammar and forbidden by I-JSON (RFC 7493), the profile RFC 8785
    requires. None has a single canonical meaning, so a
    document carrying one could not be hashed, and a reader that let it through
    deferred the refusal to whichever check hashed it first, where it read as
    that check's failure (a stream link, a fork that vanished, an unreadable
    run). Refused where the document is read, as the reader's error."""


def _refuse_constant(name: str) -> Any:
    raise NotJSON(f"{name} is not JSON (RFC 8259) and has no canonical form")


def _refuse_lone_surrogates(obj: Any) -> None:
    # json.loads joins a valid escaped pair into one character, so a surrogate
    # code point still present after parsing is a lone one.
    if isinstance(obj, str):
        if any("\ud800" <= ch <= "\udfff" for ch in obj):
            raise NotJSON("a lone surrogate is not I-JSON (RFC 7493 §2.1) and has no canonical form (RFC 8785 requires I-JSON)")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _refuse_lone_surrogates(k)
            _refuse_lone_surrogates(v)
    elif isinstance(obj, list):
        for v in obj:
            _refuse_lone_surrogates(v)


def _reader_parse_float(text: str) -> float:
    value = float(text)
    if math.isinf(value):  # 1e400: the float parser overflows to infinity without the constant hook
        raise NotJSON(f"the number {text[:24]} overflows a double and has no canonical form")
    return value


def _reader_parse_int(text: str) -> int:
    value = int(text)
    try:
        float(value)
    except OverflowError:  # integer digits past a double's range: no canonical rendering
        raise NotJSON(f"the integer {text[:24]}… ({len(text.lstrip('-'))} digits) is past a double's range and has no canonical form") from None
    return value


def _refuse_duplicate_names(pairs) -> dict:
    # I-JSON (RFC 7493 §2.3) forbids duplicate member names. Parsers disagree on
    # them (first wins, last wins, refuse), so two readers of the same bytes can
    # see two different values under one digest: a seam, refused where it is read.
    out: dict = {}
    for k, v in pairs:
        if k in out:
            raise NotJSON(f"the member name {k!r} appears twice in one object; I-JSON (RFC 7493 §2.3) forbids it and parsers disagree on which value wins")
        out[k] = v
    return out


def _as_text(text: Any) -> str:
    """The document as text. Bytes are decoded as UTF-8 and nothing else, so a
    byte-order mark stays in the text and is refused there. Python's
    `json.loads` given bytes would detect UTF-16 and UTF-32 and drop a leading
    BOM, so the attester given the bytes an input arrived as would accept what
    the gate, reading the same bytes as UTF-8, refuses."""
    if isinstance(text, (bytes, bytearray, memoryview)):
        return bytes(text).decode("utf-8")  # UnicodeDecodeError is a ValueError: not UTF-8, not read
    if not isinstance(text, str):
        raise TypeError(f"a document is text or UTF-8 bytes, not {type(text).__name__}")
    return text


def loads(text: str) -> Any:
    """`json.loads`, refusing what is not I-JSON: the bare constants (not JSON at
    all), numbers past a double's range, lone surrogates and duplicate member
    names. After this, the canonicaliser rejects nothing a format reader
    accepts, and no two conforming readers see different values in a document
    this one accepts. Held by `tests/test_not_json_is_refused_where_read.py`.
    Every format reader uses this."""
    obj = json.loads(_as_text(text), parse_constant=_refuse_constant, parse_float=_reader_parse_float, parse_int=_reader_parse_int, object_pairs_hook=_refuse_duplicate_names)
    _refuse_lone_surrogates(obj)
    return obj


# JSON's own whitespace (RFC 8259 §2). Nothing else is: U+2028, U+2029 and
# U+0085 may stand unescaped inside a JSON string, and RFC 8785 writes them so.
_JSON_WHITESPACE = " \t\r\n"


# The format's timestamp, in one place. It was defined three times -- in
# dr/record.py, dr/rows.py and dr/witness.py -- with nothing comparing them, and
# dr/receipts.py had no copy at all, which is why a receipt's `ts` was never
# checked and could carry a forged property line into the verifier's output
# (finding A of the hostile-record pass of 24 November 2026).
TS_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")

# A ledger is read whole, and every row is parsed, so its size is the reader's
# memory. A record does not get to choose that without a bound.
MAX_LEDGER_BYTES = int(os.environ.get("DR_MAX_LEDGER_BYTES") or 256 * 1024 * 1024)


def jsonl_lines(text: str):
    """The lines of a JSON Lines file, as (line number, text): split on LF
    (U+000A) and on nothing else, skipping lines that are empty or JSON
    whitespace only. A CR before the LF is JSON whitespace and is left for the
    parser. Python's `str.splitlines` also splits on U+2028, U+2029, U+0085 and
    a lone CR, the first three legal unescaped inside a JSON string and
    written literally by this format's own writer, so a reader using it broke
    an honest line in two, and two readers of one file counted different lines
    (SEAMS.md, line terminators). Every format reader splits with this."""
    return [(n, line) for n, line in enumerate(text.split("\n"), start=1) if line.strip(_JSON_WHITESPACE)]


def one_line(s) -> str:
    """`s`, with every character Python calls unprintable escaped, as `repr`
    would write it. What is returned is one line and is displayed in the order
    it is written.

    The rule is `str.isprintable`, and not a list. The list was written three
    times. First the C0 controls and DEL. Then the C1 controls and the line and
    paragraph separators, which `str.splitlines` treats as the end of a line.
    Then the embeddings, overrides and isolates that reorder a line, with a
    commit message saying "the direction marks" while U+200E, U+200F and U+061C,
    which are the direction marks, passed through raw. Unprintable is the
    Unicode categories Other and Separator, except the ASCII space: controls,
    format characters, the two separators, surrogates, private use, unassigned
    code points, and every space that is not U+0020.

    Every string a document supplies that a tool writes goes through this, by
    way of `dr.output.line`, and every property detail by way of Report.add.
    """
    if not isinstance(s, str):
        return repr(s)
    if s.isprintable():
        return s
    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in s)


def inside(root, p) -> bool:
    """`p` denotes a file under `root`. Both resolved, because either may be
    reached through a link.

    Every path a record names is resolved by a reader, and that is the reader's
    exposure: a name that escapes its directory is a file the reader did not ask
    to open. Four sites needed this -- a retained name, the ledger, a prior
    record's ledger, and a conformance corpus file -- and the first three passes
    found them one at a time, so it is defined once here rather than beside each
    caller.
    """
    from pathlib import Path
    try:
        return Path(p).resolve(strict=False).is_relative_to(Path(root).resolve(strict=False))
    except (OSError, ValueError):
        return False


class NotAFileOfItsOwn(ValueError):
    """A path that does not denote a file of the record's own. About the file.

    A `ValueError`, like every other refusal here that is a statement about the
    document: a caller that reports a `ValueError` as the document's defect is
    right to.
    """


class ReaderDeclined(Exception):
    """A check this reader did not perform. About the reader, not the document.

    Deliberately **not** a `ValueError`. A reader's own limit stopping a read is
    not evidence that the document failed anything, and the two were the same
    class until this: `LedgerTooLarge` was a `ValueError`, so the handler for a
    supplied file reported it as a defect in that file and a valid record read
    `retained: failed` at exit 2 on nothing but the reader's configured budget.
    Every caller that catches `ValueError` to mean "the document is wrong" would
    swallow this, which is why it sits outside that tree rather than under it.

    A property that depended on a file this class stopped is `unknown`, naming
    the limit, and the exit code is the one for an unestablished property. Exit 3
    stays for a fault of the tool.
    """


class LedgerTooLarge(ReaderDeclined):
    """A file this reader declines to read whole. About the reader's budget."""


# The errnos that are a statement about the path a record named, rather than
# about this process. Anything else from `open` is ours to report as ours.
# The errnos that are a statement about the path a record named, rather than
# about this process. EACCES and EPERM are deliberately absent: measured as an
# unprivileged user, a directory that user cannot enter came back as
# NotAFileOfItsOwn, errno 13, which blames the record for the reader's own
# permissions. They are ReaderDeclined below.
ABOUT_THE_PATH = frozenset(
    e for e in (
        getattr(errno, name, None)
        for name in ("ENOENT", "ENOTDIR", "EISDIR", "ENAMETOOLONG", "ELOOP",
                     "ENXIO", "EOVERFLOW")
    ) if e is not None
)

NOT_OURS_TO_READ = frozenset(
    e for e in (getattr(errno, n, None) for n in ("EACCES", "EPERM")) if e is not None
)


class NotReadable(ReaderDeclined):
    """A file this reader is not permitted to open. About the reader."""


class OutsideTheRoot(ValueError):
    """A name that does not stay inside the directory it was to stay in."""


# O_NOCTTY so a terminal device never becomes this process's controlling
# terminal; O_NONBLOCK so a FIFO returns from open instead of waiting for a
# writer; O_NOFOLLOW so the kernel refuses a link rather than a check that can
# be raced. O_NOFOLLOW covers the final component only, which is why
# `read_named` walks the components rather than handing the whole path to open.
_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_FLAGS = (os.O_RDONLY | os.O_NONBLOCK
          | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NOCTTY", 0))


def _checked(fd, where: str):
    """`fd`, confirmed to be a regular file, with its size. The check is on the
    descriptor, so the file checked is the file that was opened: that much
    cannot be raced. Containment is a separate matter and is held by
    construction in `read_named`, not by this."""
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode):
        os.close(fd)
        raise NotAFileOfItsOwn(
            f"{one_line(where)} is not a regular file; a record's own file is one")
    return st.st_size


def _opened(path, dir_fd=None, where=None, flags: int | None = None):
    """One descriptor on one file, type-checked. Private: callers use
    `read_named` or `read_argument`, which differ in whether a link is the
    record's doing or the reader's."""
    where = where if where is not None else str(path)
    try:
        fd = os.open(path, _FLAGS if flags is None else (flags | _FLAGS & ~os.O_RDONLY), dir_fd=dir_fd)
    except OSError as exc:
        # `except OSError` alone was wrong in a way that took a mutation to
        # find: TimeoutError is a subclass of OSError, so an alarm raised while
        # open blocked was re-raised as the document's defect and the test for
        # the non-blocking flag passed with the reader hung.
        if exc.errno == errno.ELOOP:
            raise NotAFileOfItsOwn(
                f"{one_line(where)} is a symbolic link; a record's own file is a "
                "regular file, not a link to one") from exc
        if exc.errno in NOT_OURS_TO_READ:
            raise NotReadable(
                f"{one_line(where)} could not be opened: {exc.strerror}. That is "
                "this reader's permissions and not the record's doing") from exc
        if exc.errno in ABOUT_THE_PATH:
            raise NotAFileOfItsOwn(
                f"{one_line(where)} could not be opened as a file of its own: "
                f"{exc.strerror}") from exc
        raise
    _checked(fd, where)
    return fd


def _to_bound(fd, limit: int | None, where: str) -> bytes:
    """Read, declining at the bound rather than at a size read beforehand.

    `fstat`'s `st_size` is not the amount a read returns. `/proc` reports 0 and
    hands over a kilobyte or more, and an ordinary file can grow between the
    stat and the read: measured, 1,413 bytes from `/proc/self/status` and 5,000
    from a file that grew, both under a limit of 10. So the bound is applied to
    the bytes, by reading one more than it allows and declining if that byte
    arrives.
    """
    cap = MAX_LEDGER_BYTES if limit is None else limit
    with io.open(fd, "rb", closefd=True) as f:
        data = f.read(cap + 1)
    if len(data) > cap:
        raise LedgerTooLarge(
            f"{one_line(where)} is longer than the {cap} bytes this reader reads; "
            f"it is parsed whole, so its size is this process's memory. Set "
            f"DR_MAX_LEDGER_BYTES to read it anyway.")
    return data


def _under(root, name, flags: int | None = None):
    """A descriptor on `name` beneath `root`, with no link at any step."""
    here, last = _walked(root, name)
    try:
        return _opened(last, dir_fd=here, where=str(name), flags=flags)
    finally:
        os.close(here)


def _walked(root, name):
    """A descriptor on the directory that holds `name` beneath `root`, and the
    last component of `name`. The caller closes the descriptor.

    `O_NOFOLLOW` refuses a link as the final component and says nothing about
    the ones before it. With `inside` the path was resolved and then opened,
    which is a check followed by an open and can be raced; and with no root at
    all a linked directory was simply followed. Measured at eee3ae4: a link
    named `sub_proc` pointing at `/proc/self` gave up 33,938 bytes of this
    process's environment.

    So the root is opened once, each component beneath it is opened relative to
    the one before with `O_NOFOLLOW`, and containment then holds because no
    step can leave. The root itself is the reader's own path and may be reached
    through a link; only what the record names is held to this.
    """
    name = str(name)
    parts = PurePosixPath(name).parts
    if PurePosixPath(name).is_absolute() or not parts:
        raise OutsideTheRoot(
            f"{one_line(name)} is not a name inside {one_line(str(root))}")
    if any(part in ("..", ".") for part in parts):
        raise OutsideTheRoot(
            f"{one_line(name)} does not stay inside {one_line(str(root))}")
    try:
        here = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    except OSError as exc:
        raise NotAFileOfItsOwn(
            f"{one_line(str(root))} is not a directory to read from: "
            f"{exc.strerror}") from exc
    try:
        for part in parts[:-1]:
            try:
                nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY
                              | getattr(os, "O_NOFOLLOW", 0), dir_fd=here)
            except OSError as exc:
                # O_NOFOLLOW with O_DIRECTORY reports ENOTDIR for a link, not
                # ELOOP: with the link unfollowed, the link itself is not a
                # directory. So the errno does not say whether a link was
                # involved and an lstat is what distinguishes them. Without this
                # the message read "is not a directory of the record's own",
                # which is true and does not tell the reader a link took the
                # name out of the directory.
                linked = False
                try:
                    linked = stat.S_ISLNK(os.lstat(part, dir_fd=here).st_mode)
                except OSError:
                    pass
                if linked or exc.errno == errno.ELOOP:
                    raise OutsideTheRoot(
                        f"{one_line(name)} reaches {one_line(part)} through a "
                        f"link, so it does not stay inside "
                        f"{one_line(str(root))}") from exc
                if exc.errno in NOT_OURS_TO_READ:
                    raise NotReadable(
                        f"{one_line(name)}: {one_line(part)} could not be "
                        f"entered: {exc.strerror}. That is this reader's "
                        "permissions and not the record's doing") from exc
                raise NotAFileOfItsOwn(
                    f"{one_line(name)}: {one_line(part)} is not a directory of "
                    f"the record's own: {exc.strerror}") from exc
            os.close(here)
            here = nxt
        return here, parts[-1]
    except BaseException:
        os.close(here)
        raise


def read_named(root, name, limit: int | None = None) -> bytes:
    """The bytes of a file a record names, beneath `root`. No link at any step.

    `root` is required. It was optional once and none of the twenty-eight call
    sites passed it, so every one of them read without containment while the
    signature suggested otherwise.
    """
    fd = _under(root, name)
    return _to_bound(fd, limit, str(name))


def _a_file_that_is_there(last, here, name) -> int:
    """The mode of `last` in the directory `here`, which must be a regular file
    already. Looked at without following a link, and not what containment rests
    on: it is the difference between rewriting a file a record holds and
    bringing a new name into its directory."""
    try:
        there = os.lstat(last, dir_fd=here)
    except OSError as exc:
        if exc.errno in NOT_OURS_TO_READ:
            raise NotReadable(
                f"{one_line(str(name))} could not be looked at: {exc.strerror}. "
                "That is this writer's permissions and not the record's doing") from exc
        raise NotAFileOfItsOwn(
            f"{one_line(str(name))} could not be opened as a file of its own: "
            f"{exc.strerror}") from exc
    if stat.S_ISLNK(there.st_mode):
        raise NotAFileOfItsOwn(
            f"{one_line(str(name))} is a symbolic link; a record's own file is a "
            "regular file, not a link to one")
    if not stat.S_ISREG(there.st_mode):
        raise NotAFileOfItsOwn(
            f"{one_line(str(name))} is not a regular file; a record's own file is one")
    return stat.S_IMODE(there.st_mode)


def write_named(root, name, data, limit: int | None = None) -> None:
    """Put `data` under `name` beneath `root`, with no link at any step, and
    without writing into the file that is there.

    The read side was the half that got attention, and a write through a link
    leaves the reader's machine changed rather than merely read. Measured on
    `examples/acceptance/forge.py` with a record whose ledger is a link to a
    file elsewhere: `forge.py tamper-row <record> 1` exited 0 and rewrote the
    file elsewhere.

    The same component walk as `read_named`, so containment holds because no
    step can leave. What the walk cannot see is a hard link: a second name, in
    another directory, for the file this name leads to. It is a regular file
    and no component of its path is a link. Measured on 28 November 2026: with
    the ledger a second name for a file elsewhere, `forge.py tamper-row` exited
    0 and the file elsewhere changed.

    So nothing is written into the existing file. A new file is created in the
    same directory, by a name no one chose, with the mode of the old one; the
    data goes into that; and the directory entry is then moved onto it. The
    name ends up holding the new bytes, and any other name the old file had
    still holds the old ones. Every step is relative to the descriptor the walk
    returned, and neither creating a file nor renaming one follows a link, so
    no ordering of these steps against someone else's writes puts a byte
    outside the directory.

    For a day this refused a file with a second name instead, by its link
    count, after opening it. That closed what was measured and left a check
    before a write, and it refused a record in any tree whose files are shared
    by hard link, which is how several backup tools store one.

    The name must already be a regular file: these callers rewrite a file a
    record holds, and bringing a new name into a record's directory is a
    different function with a different purpose. That is looked at first and
    is not what the containment rests on.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    cap = MAX_LEDGER_BYTES if limit is None else limit
    if len(data) > cap:
        raise LedgerTooLarge(
            f"{one_line(str(name))} would be {len(data)} bytes and this writer "
            f"writes at most {cap}")
    here, last = _walked(root, name)
    try:
        mode = _a_file_that_is_there(last, here, name)
        tmp = f".{secrets.token_hex(8)}.writing"
        try:
            out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, mode, dir_fd=here)
        except OSError as exc:
            if exc.errno in NOT_OURS_TO_READ or exc.errno == errno.EROFS:
                raise NotReadable(
                    f"{one_line(str(name))} could not be replaced: a file cannot be "
                    f"created beside it ({exc.strerror}). That is this writer's "
                    "permissions and not the record's doing") from exc
            raise
        try:
            with io.open(out, "wb", closefd=True) as f:
                f.write(data)
                os.fchmod(f.fileno(), mode)      # the mode asked for, whatever the umask took off
            os.replace(tmp, last, src_dir_fd=here, dst_dir_fd=here)
        except BaseException:
            try:
                os.unlink(tmp, dir_fd=here)
            except OSError:
                pass
            raise
    finally:
        os.close(here)


def write_argument(path, data, limit: int | None = None) -> None:
    """Write `data` to a path the caller gave directly, refusing a link.

    The write side's second entry point, mirroring `read_argument`: there is no
    root, so there is no containment to claim, and the only question is whether
    the final component is a file of its own. `O_CREAT` is here and not in
    `write_named`, because this is an output a caller is naming and that a
    caller is free to name for the first time, while `write_named` rewrites a
    file a record already holds.
    """
    if isinstance(data, str):
        data = data.encode("utf-8")
    cap = MAX_LEDGER_BYTES if limit is None else limit
    if len(data) > cap:
        raise LedgerTooLarge(
            f"{one_line(str(path))} would be {len(data)} bytes and this writer "
            f"writes at most {cap}")
    fd = _opened(os.fspath(path), where=path,
                 flags=os.O_WRONLY | os.O_CREAT | os.O_TRUNC)
    with io.open(fd, "wb", closefd=True) as f:
        f.write(data)


def read_argument(path, limit: int | None = None) -> bytes:
    """The bytes of a file the reader named on its own command line.

    A link here is the reader's business: their own path may go through one, and
    refusing it as "a record's own file" would be a statement about a document
    that has nothing to do with it. The type check and the bound still apply.
    """
    path = str(path)
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | getattr(os, "O_NOCTTY", 0))
    except OSError as exc:
        if exc.errno in NOT_OURS_TO_READ:
            raise NotReadable(
                f"{one_line(path)} could not be opened: {exc.strerror}") from exc
        if exc.errno in ABOUT_THE_PATH:
            raise NotAFileOfItsOwn(
                f"{one_line(path)} could not be read: {exc.strerror}") from exc
        raise
    _checked(fd, path)
    return _to_bound(fd, limit, path)



def _named_or_argument(path, root, limit: int | None = None) -> bytes:
    """`read_named` when a root is given, `read_argument` when it is not.

    A call site holds a whole path rather than a name, so the name is taken from
    it lexically, by `relative_to`. Lexically and not by resolving: resolving is
    what `inside` did, and a resolved path is a check that is then opened.
    `read_named` walks the name it is given, component by component, so a link
    anywhere in it is refused there rather than here.
    """
    if root is None:
        # Every call site has made its choice, so there is no default to fall
        # back on. While they were being converted this took the file's own
        # directory as the root, which refused a link at the final component
        # exactly as the single function had and weakened nothing; that is gone
        # now the count is zero, because a default here is where a new site
        # would quietly arrive with no containment.
        raise TypeError(
            f"reading {path!s} needs a choice: root=<the directory the file must "
            "stay inside> for a file a record names, where no link is allowed at "
            "any step, or argument=True for a path this reader was given, where "
            "a link is the reader's own business")
    try:
        name = PurePosixPath(str(path)).relative_to(PurePosixPath(str(root)))
    except ValueError:
        # A path that is not under the root it was given. Falling back to the
        # whole path read it beneath the root instead:
        # read_jsonl("real/policy.json", root="rec") read rec/real/policy.json,
        # which is a different file and one the caller never named.
        raise OutsideTheRoot(
            f"{one_line(str(path))} is not under {one_line(str(root))}, so it is "
            "not a name that root can resolve") from None
    return read_named(root, name, limit)


def read_jsonl(path, root=None, argument: bool = False) -> list:
    """`jsonl_lines` over a file, read as bytes and decoded as UTF-8. Not
    `read_text`: Python's text mode turns a lone CR into LF before any splitter
    sees it, which ends a line inside a row that carries a CR as JSON
    whitespace between its tokens."""
    # A record names this file, and five reader call sites resolved it without a
    # containment check -- dr/verify.py had the guard and tools/verify_arrival.py
    # (three reads) and tools/record_files.py did not, so rederive and
    # verify_arrival read and parsed files outside the directory they were given
    # while dr.verify refused the same directory. Three passes found this class at
    # six sites one at a time, so the refusal is here, in the reader every one of
    # them goes through, rather than beside each caller. Measured first: this tree
    # contains no symlink at all, so nothing honest is refused.
    # The question is whether this is a regular file of the record's own, and
    # asking "is it a link" was the wrong question: it enumerated one of the
    # things a path can be instead of requiring the thing it must be. A FIFO
    # named as the ledger hung tools/verify_arrival.py indefinitely, and
    # /dev/zero has st_size 0, so it passed the byte bound below and was read
    # until the process was killed. One lstat answers it for a link, a FIFO, a
    # device, a socket and a directory at once.
    raw = read_argument(path) if argument else _named_or_argument(path, root)
    return jsonl_lines(raw.decode("utf-8"))


def _input_parse_float(text: str) -> float:
    value = _reader_parse_float(text)
    if Decimal(text) != Decimal(_float(value)):
        raise NotAnInput(
            f"the number {text[:32]} is not the number its canonical bytes spell: a double reads it as {_float(value)}, "
            f"so its digest also stands for {_float(value)}, and a reader that keeps every digit (OPA, Go's json.Number) "
            "decides a different number; not an input")
    return value


def loads_input(text: str) -> Any:
    """`loads` for text that carries an input, which additionally refuses a
    number whose spelling denotes a different value from the one its canonical
    bytes denote: more digits than a double holds (`1.00000000000000001`
    reads as 1) or a magnitude a double cannot hold (`1e-400` reads as 0). Its
    digest is the digest of the double's value, and a party that reads the
    same text keeping every digit decides another number under that digest:
    equal digests and unequal decisions, for numbers with a fraction or an
    exponent. Other spellings of
    the same value (`1E2`, `100.0`, `1.0e2`) are accepted: they spell exactly
    the value the canonical bytes do. Integers past ±(2**53 - 1), whose
    canonical bytes also spell their neighbours, are refused by
    `canonical_input`, as before. Documents are read with `loads`; this is
    the input's reader, as `canonical_input` is the input's value."""
    obj = json.loads(_as_text(text), parse_constant=_refuse_constant, parse_float=_input_parse_float, parse_int=_reader_parse_int, object_pairs_hook=_refuse_duplicate_names)
    _refuse_lone_surrogates(obj)
    return obj


# The largest integer magnitude whose canonical rendering names it alone: past
# this, two integers render as the same double (2**53 + 1 renders as 2**53).
# Number.MAX_SAFE_INTEGER; RFC 7493 (I-JSON) §2.2.
MAX_INPUT_INTEGER = 2**53 - 1


class NotAnInput(NotCanonicalisable):
    """The object's canonical bytes do not determine it, so a digest over them
    could stand for a different value than the one decided."""


def _refuse_unsafe_integers(obj: Any, where: str = "input") -> None:
    if isinstance(obj, bool) or obj is None:
        return
    if isinstance(obj, int):
        if not -MAX_INPUT_INTEGER <= obj <= MAX_INPUT_INTEGER:
            raise NotAnInput(f"{where} is the integer {obj}, beyond \u00b1(2**53 - 1); its canonical bytes also stand for other integers")
    elif isinstance(obj, dict):
        for k, v in obj.items():
            _refuse_unsafe_integers(v, f"{where}.{k}")
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _refuse_unsafe_integers(v, f"{where}[{i}]")


def _parse_int(text: str) -> Any:
    i = int(text)
    # Text this long can only be a double's rendering (integers that long are
    # refused above), so it is read back as the double it renders.
    return i if -MAX_INPUT_INTEGER <= i <= MAX_INPUT_INTEGER else float(text)


def canonical_input(obj: Any) -> Any:
    """The value an input's digest covers: its canonical bytes, read back.

    Equal digests must mean equal decisions, and a decider has its own type
    model: `{"order_id": 396}` and `{"order_id": 396.0}` have one canonical form
    and one digest, and a decider that checks for an integer decides them
    differently. So every party that decides an input decides this value
    instead (the gate before deciding, replay before re-deciding, the attester
    before signing): two inputs with equal canonical bytes become the same
    value, and any deterministic decider then decides them the same way. The
    cost is that a decider cannot tell 396 from 396.0, which for a format that
    identifies inputs by digest is the correct behaviour.

    Refused (NotAnInput): an integer beyond +/-(2**53 - 1), whose canonical
    bytes also stand for its neighbours. `canonical_bytes` itself is unchanged
    and still renders such an integer as RFC 8785 does, so no digest moves and
    the conformance corpora that carry 64-bit values in their own data are
    unaffected; the refusal is of an *input*, not of a document."""
    _refuse_unsafe_integers(obj)
    return json.loads(canonical_bytes(obj).decode("utf-8"), parse_int=_parse_int)


def same_value(a: Any, b: Any) -> bool:
    """Structural equality that also compares number types: 396 is not 396.0."""
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(same_value(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(same_value(x, y) for x, y in zip(a, b))
    return a == b


def legacy_sorted_json_bytes(obj: Any) -> bytes:
    """The pre-19-October encoding, kept so the byte-identity check can be re-run."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def digest_bytes(data: bytes) -> str:
    return DIGEST_PREFIX + hashlib.sha256(data).hexdigest()


def digest_obj(obj: Any) -> str:
    return digest_bytes(canonical_bytes(obj))


# `a_file_of_its_own` stood here and is gone. It answered the same question as
# `opened` by `lstat` on the path, and `open` then happened separately, so the
# name could be replaced between the two. Two ways to ask one question is the
# shape this project guards against, and the raceable one is the one to lose.
# `opened` checks the descriptor it returns.


def digest_file(path, root=None, argument: bool = False) -> str:
    # The bound applies here too, and it is the bytes that are counted rather
    # than a size read beforehand: `st_size` is 0 for /proc and stale for a file
    # that grows. Streaming would avoid holding the file, but a digest of a file
    # this reader declined to read whole is not a digest it should state.
    raw = read_argument(path) if argument else _named_or_argument(path, root)
    return DIGEST_PREFIX + hashlib.sha256(raw).hexdigest()


def is_digest(value: Any) -> bool:
    return (
        isinstance(value, str)
        and value.startswith(DIGEST_PREFIX)
        and len(value) == len(DIGEST_PREFIX) + 64
        and all(c in "0123456789abcdef" for c in value[len(DIGEST_PREFIX):])
    )
