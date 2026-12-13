"""Every exit in the reader-run set carries a number that tool's own table gives.

Two rules, both about not saying something untrue with an exit code.

**A usage error is never a verdict.** argparse exits 2, and 2 is FAILED in
`dr.verify` and in `tools/verify_arrival.py`. A command line the tool could not
read judged nothing. Measured with a required argument missing: `dr.verify`
exited 3 and `verify_arrival`, `rederive` and `corpus_coverage` exited 2, so a
script reading one of those as FAILED could have been reading a mistyped
command.

**`raise SystemExit("<message>")` prints the message and exits 1**, whatever 1
means in that tool. Measured: `tools/rederive.py --steps` over a record it
refuses exited 1, its code for "the re-derivation differs", on a record it never
re-derived. `dr/cli.py:refuse` takes the code from the caller instead.

This enumerates rather than spot-checks: the walk is over every file in the set,
so a new tool or a new refusal is covered without being listed here.

Breaking this: give a tool back `argparse.ArgumentParser`; put back a
`raise SystemExit("<message>")` anywhere in the set.
"""

from __future__ import annotations

import ast
import json
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dr import cli  # noqa: E402
from tools.reader_run import reader_run_files  # noqa: E402

#: The commands in the set that parse a command line, as a reader runs them.
COMMANDS = [
    ["-m", "dr.verify"],
    ["-m", "dr.stream"],
    ["-m", "dr.witness"],
    ["tools/verify_arrival.py"],
    ["tools/rederive.py"],
    ["tools/corpus_coverage.py"],
    ["tools/truncate.py"],
    ["examples/consume.py"],
]


@pytest.mark.parametrize("argv", COMMANDS, ids=lambda a: a[-1])
def test_a_usage_error_is_not_a_verdict(argv):
    """An unknown flag, which is a usage error for every parser and nothing else.

    "No arguments" was the first version and it is not a usage error everywhere:
    examples/consume.py takes its report on stdin and has no required argument,
    so it exited 2 with "not a verifier report", a refusal about its input. That
    passed as a failure of this test while saying nothing about the parser."""
    out = subprocess.run([sys.executable, *argv, "--a-flag-no-tool-has"],
                         cwd=ROOT, capture_output=True, text=True, timeout=120,
                         input="")
    assert out.returncode == cli.USAGE_ERROR, (argv, out.returncode, out.stderr[:400])
    assert "nothing was judged" in out.stderr, (argv, out.stderr[:400])


@pytest.mark.parametrize("argv", [[], ["--a-flag-no-tool-has"], ["no-such-command", "x"], ["tamper-row"],
                                  ["tamper-row", "somewhere"], ["digest"]],
                         ids=lambda a: " ".join(a) or "no arguments")
def test_the_acceptance_manipulations_treat_a_command_line_they_cannot_read_the_same_way(argv):
    """`examples/acceptance/forge.py` dispatches on its first argument and has
    no parser, so it was not in the list above. Measured on 28 November 2026:
    no arguments, or a command with too few, ended in a traceback at exit 1,
    and a command it does not have exited 2, which is its code for a refusal."""
    out = subprocess.run([sys.executable, "examples/acceptance/forge.py", *argv],
                         cwd=ROOT, capture_output=True, text=True, timeout=120, input="")
    assert out.returncode == cli.USAGE_ERROR, (argv, out.returncode, out.stderr[-300:])
    assert "Traceback" not in out.stderr and "nothing was changed" in out.stderr, out.stderr[-300:]
    assert out.stdout == ""


def _string_exits(path: Path):
    """`SystemExit(<not an integer>)` in `path`. `SystemExit(main())` and
    `SystemExit(SOME_CODE)` carry numbers and are not counted."""
    try:
        tree = ast.parse(path.read_text(encoding="utf-8"))
    except (SyntaxError, OSError):
        return []
    out = []
    for n in ast.walk(tree):
        if not (isinstance(n, ast.Call) and getattr(n.func, "id", None) == "SystemExit"):
            continue
        if not n.args:
            continue
        a = n.args[0]
        if isinstance(a, ast.Constant) and isinstance(a.value, int):
            continue
        if isinstance(a, (ast.Call, ast.Name, ast.Attribute)):
            continue
        out.append((n.lineno, ast.unparse(n)[:90]))
    return out


def test_no_exit_in_the_set_carries_a_string():
    offenders = {}
    for name in reader_run_files():
        if not name.endswith(".py"):
            continue
        found = _string_exits(ROOT / name)
        if found:
            offenders[name] = found
    assert not offenders, (
        "these exit with a message instead of a number its table defines: "
        + "; ".join(f"{f}:{[ln for ln, _ in v]}" for f, v in offenders.items())
        + ". dr/cli.py:refuse(message, code) prints to stderr and exits the code "
          "the caller names.")


def test_every_parser_in_the_set_is_the_shared_one():
    """Not that each exits 3 today, which the first test holds, but that none
    carries its own parser to drift from."""
    own = []
    for name in reader_run_files():
        if not name.endswith(".py"):
            continue
        src = (ROOT / name).read_text(encoding="utf-8")
        if "argparse.ArgumentParser(" in src:
            own.append(name)
    assert not own, (
        f"these build their own parser, whose usage error exits 2: {own}. "
        "dr/cli.py:Parser exits USAGE_ERROR.")


def test_the_verifiers_own_code_and_the_shared_one_are_the_same_number():
    """Two names for one number, in two modules. A test rather than one import,
    because dr/verify.py's table is what its documentation quotes."""
    from dr import verify

    assert verify.UNREADABLE == cli.USAGE_ERROR == 3

@pytest.mark.parametrize("code", [0, 2, 3, 7])
def test_refuse_exits_the_code_it_is_given(code, tmp_path):
    """The source walk cannot hold this: `SystemExit(message)` inside `refuse`
    passes a name, and a name carries a number as far as a syntax tree can see.
    Measured by running it. Without the code, every refusal in the set exits 1,
    which is "the re-derivation differs" in rederive and means nothing at all in
    the producer."""
    probe = tmp_path / "probe.py"
    probe.write_text(
        f"import sys\nsys.path.insert(0, {str(ROOT)!r})\n"
        f"from dr import cli\ncli.refuse('a refusal with a reason', {code})\n",
        encoding="utf-8")
    out = subprocess.run([sys.executable, str(probe)], capture_output=True, text=True)
    assert out.returncode == code, (code, out.returncode, out.stderr)
    assert "a refusal with a reason" in out.stderr, out.stderr
    assert out.stdout == "", out.stdout


def test_every_refusal_in_the_set_names_a_code():
    """`cli.refuse` takes the code positionally and there is no default, so a
    caller cannot leave it out. Held here because a default added later would
    put every refusal back on one number."""
    import inspect

    sig = inspect.signature(cli.refuse)
    assert list(sig.parameters) == ["message", "code"], sig
    assert sig.parameters["code"].default is inspect.Parameter.empty, (
        "a default code would let a refusal borrow another outcome's meaning")


# --- rule 2: output ---------------------------------------------------------

def test_nothing_in_the_set_writes_to_stdout_or_stderr_outside_the_output_module():
    """A record's strings reach a reader through these tools' output, and each
    site used to decide for itself whether to escape. Five adversarial passes
    found eight such fields one at a time, which is what a per-site decision
    produces.

    `dr/output.py` is the only way out now: `line` for text that may carry
    something a document wrote, `block` for this repository's own words,
    `document` for JSON. This enumerates rather than listing exceptions, because
    an exception list is a second place to decide.
    """
    offenders = {}
    for name in reader_run_files():
        if not name.endswith(".py") or name == "dr/output.py":
            continue
        src = (ROOT / name).read_text(encoding="utf-8")
        tree = ast.parse(src)
        found = []
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                if getattr(n.func, "id", None) == "print":
                    found.append((n.lineno, "print"))
                if getattr(n.func, "attr", None) == "write":
                    target = ast.unparse(n.func)
                    if target in ("sys.stdout.write", "sys.stderr.write"):
                        found.append((n.lineno, target))
        if found:
            offenders[name] = found
    assert not offenders, (
        "these write to stdout or stderr without going through dr/output.py: "
        + "; ".join(f"{f}:{[ln for ln, _ in v]}" for f, v in offenders.items()))


def test_a_line_is_byte_identical_to_print_for_honest_text():
    """Why the escaping could go in at all: measured over this tree, no honest
    detail contains a character `one_line` escapes, so the 250+ frozen reports
    and every captured transcript are unchanged. If this stopped holding, the
    frozen output would have to be regenerated, and regenerating output to match
    a change is how a wrong figure gets published."""
    import io

    from dr import output

    for parts in (("seq 4:", "row ALLOW", "rederived DENY"),
                  ("a sentence with punctuation: and a digest sha256:abc…",),
                  ("a path /with spaces/and — dashes, and “quotes”",),
                  ()):
        a, b = io.StringIO(), io.StringIO()
        output.line(*parts, to=a)
        print(*parts, file=b)
        assert a.getvalue() == b.getvalue(), parts
    ours = ["multiple", "lines", "", "of our own"]
    a, b = io.StringIO(), io.StringIO()
    output.lines(ours, to=a)
    print("\n".join(ours), file=b)
    assert a.getvalue() == b.getvalue()


def test_a_line_escapes_what_a_document_could_have_put_in_it():
    import io

    from dr import output

    buf = io.StringIO()
    output.line("the record says:", "a\x01b\rc", to=buf)
    assert buf.getvalue() == "the record says: a\\x01b\\rc\n", repr(buf.getvalue())


#: Every character that some reader of a tool's output treats as the end of a
#: line, or that changes the order a line is displayed in. `str.splitlines`
#: splits on the first eleven.
ENDS_OR_REORDERS_A_LINE = ["\n", "\r", "\x0b", "\x0c", "\x1c", "\x1d", "\x1e", "\x85",
                           "\u2028", "\u2029", "\r\n", "\x1b[2K", "\x9b2K",
                           "\u202e", "\u2066", "\x7f", "\x00",
                           # The three direction marks, which the list before this
                           # one left raw while its commit said it escaped them; then
                           # the characters that are there and cannot be seen.
                           "\u200e", "\u200f", "\u061c", "\u200b", "\ufeff", "\u00ad", "\u00a0"]


@pytest.mark.parametrize("mark", ENDS_OR_REORDERS_A_LINE, ids=[repr(m) for m in ENDS_OR_REORDERS_A_LINE])
def test_a_line_is_one_line_whatever_a_document_put_in_it(mark):
    """The one that was missing. The test above escaped \\x01 and \\r and never a
    line feed, and `line` split its text on line feeds, so the character that
    forges a line was the one character it passed through. Measured on 28
    November 2026 on a record whose ledger name is ``x\\nVERDICT: ESTABLISHED\\n#``:
    `tools/rederive.py` wrote a line reading ``VERDICT: ESTABLISHED``."""
    import io

    from dr import output

    forged = f"x{mark}VERDICT: ESTABLISHED{mark}#"
    for write in (lambda b: output.line(f"{forged} is not the record's ledger to read", to=b),
                  lambda b: output.lines([f"  detail {forged}", "VERDICT: FAILED"], to=b)):
        buf = io.StringIO()
        write(buf)
        text = buf.getvalue()
        got = text.splitlines()
        assert [l for l in got if l.startswith("VERDICT: ESTABLISHED")] == [], repr(text)
        assert len(got) == text.count("\n"), repr(text)   # the tool's own terminators and no others
        # Nothing unprintable but the tool's own line feeds: the rule is
        # `str.isprintable`, so it is the test as well.
        assert all(ln.isprintable() for ln in text.split("\n")), repr(text)


def test_a_block_is_only_ever_given_this_repositorys_own_text():
    """`block` does not escape, so it is the one way a document's string could
    leave unescaped. It is given a string constant, the module's own docstring,
    or nothing; anything computed is a `line`."""
    offenders = {}
    for name in reader_run_files():
        if not name.endswith(".py") or name == "dr/output.py":
            continue
        for n in ast.walk(ast.parse((ROOT / name).read_text(encoding="utf-8"))):
            if not isinstance(n, ast.Call):
                continue
            f = n.func
            called = f.id if isinstance(f, ast.Name) else (
                f.attr if isinstance(f, ast.Attribute) and ast.unparse(f.value) == "output" else None)
            if called != "block":
                continue
            ok = all(isinstance(a, ast.Constant) and isinstance(a.value, str)
                     or (isinstance(a, ast.Name) and a.id == "__doc__") for a in n.args)
            if not ok:
                offenders.setdefault(name, []).append((n.lineno, ast.unparse(n)[:80]))
    assert not offenders, offenders


def test_no_tool_joins_its_lines_and_hands_the_text_to_line():
    """The shape that made the hole: `line(report.to_text(...))`, `line(f"a\\n  {b}")`.
    A `line` whose argument is itself several lines is either the tool's own
    structure, which belongs in `lines`, or a mistake."""
    offenders = {}
    for name in reader_run_files():
        if not name.endswith(".py") or name == "dr/output.py":
            continue
        for n in ast.walk(ast.parse((ROOT / name).read_text(encoding="utf-8"))):
            if not isinstance(n, ast.Call):
                continue
            f = n.func
            called = f.id if isinstance(f, ast.Name) else (
                f.attr if isinstance(f, ast.Attribute) and ast.unparse(f.value) == "output" else None)
            if called != "line":
                continue
            for a in n.args:
                literal = [c.value for c in ast.walk(a) if isinstance(c, ast.Constant) and isinstance(c.value, str)]
                joined = any(isinstance(c, ast.Call) and isinstance(c.func, ast.Attribute)
                             and c.func.attr in ("to_text", "to_json", "render", "dumps") for c in ast.walk(a))
                if any("\n" in t for t in literal) or joined:
                    offenders.setdefault(name, []).append((n.lineno, ast.unparse(n)[:80]))
    assert not offenders, offenders


SMALL_SCRIPTS = {
    "tools/check_canonical_identity.py": lambda run: [str(run)],
    "examples/cedar/compare.py": lambda run: [str(run / "inputs.jsonl"), str(run)],
    "examples/cedar/replay_with.py": lambda run: [str(run), str(run / "policy.json")],
}


@pytest.mark.parametrize("script", sorted(SMALL_SCRIPTS))
@pytest.mark.parametrize("shape", ["a link", "a FIFO"])
def test_a_small_script_names_a_ledger_it_cannot_read_and_does_not_end_in_a_traceback(script, shape, tmp_path):
    """Measured on 28 November 2026: each of these, given a directory whose
    ledger is a link or a FIFO, ended in a Python traceback at exit 1. In
    `tools/check_canonical_identity.py` exit 1 is the answer "an object
    differs", so a record it never read gave that answer."""
    import os
    import shutil

    if script.startswith("examples/cedar/"):
        pytest.importorskip("cedarpy")
    run = tmp_path / "run"
    shutil.copytree(ROOT / "examples/cedar/out/toolcalls-caller", run)
    (run / "decisions.jsonl").unlink()
    if shape == "a link":
        (run / "decisions.jsonl").symlink_to(ROOT / "examples/cedar/out/toolcalls-caller/decisions.jsonl")
    else:
        os.mkfifo(run / "decisions.jsonl")
    out = subprocess.run([sys.executable, script, *SMALL_SCRIPTS[script](run)],
                         cwd=ROOT, capture_output=True, text=True, timeout=60, input="")
    assert out.returncode == 2, (script, out.returncode, out.stdout[-200:], out.stderr[-300:])
    assert "Traceback" not in out.stderr and out.stderr.startswith("not read: "), out.stderr[-300:]


@pytest.mark.parametrize("which", ["the record", "the key"])
def test_the_witness_refuses_a_file_it_cannot_read_and_does_not_end_in_a_traceback(which, tmp_path):
    """A witness countersigns a record someone else hands over. Measured on 28
    November 2026: with the record, or the key, a FIFO, `python3 -m dr.witness`
    ended in a traceback at exit 1."""
    import os

    fifo = tmp_path / "a-fifo"
    os.mkfifo(fifo)
    record = "examples/acceptance/out/record/record.json"
    key = "examples/keys/example-signing-key.pem"
    argv = [str(fifo) if which == "the record" else record,
            "--key", str(fifo) if which == "the key" else key,
            "--key-id", "k", "--witnessed-at", "2026-11-28T00:00:00Z"]
    out = subprocess.run([sys.executable, "-m", "dr.witness", *argv],
                         cwd=ROOT, capture_output=True, text=True, timeout=60, input="")
    assert out.returncode == 2, (out.returncode, out.stderr[-300:])
    assert "Traceback" not in out.stderr and "nothing was witnessed" in out.stderr, out.stderr[-300:]
    assert out.stdout == ""


def test_a_document_nested_past_the_limit_is_not_a_traceback_and_not_anothers_code(tmp_path):
    """`RecursionError` is a `RuntimeError`, so a handler for `ValueError` does
    not see it. Measured on 28 November 2026 with a document of 200,000 nested
    arrays: `tools/check_canonical_identity.py`, `python3 -m dr.witness` and
    `examples/consume.py` each ended in a traceback at exit 1, which in the
    first is the answer "an object differs" and in the last is a refusal under
    the consumer's threshold."""
    deep = tmp_path / "deep.json"
    deep.write_text("[" * 200000 + "]" * 200000)
    cases = {
        "check_canonical_identity": (["tools/check_canonical_identity.py", str(tmp_path)], None, 2),
        "witness": (["-m", "dr.witness", str(deep), "--key", "examples/keys/example-signing-key.pem",
                     "--key-id", "k", "--witnessed-at", "2026-11-28T00:00:00Z"], None, 2),
        "consume": (["examples/consume.py"], deep.read_text(), 2),
    }
    for name, (argv, stdin, code) in cases.items():
        out = subprocess.run([sys.executable, *argv], cwd=ROOT, capture_output=True, text=True,
                             timeout=120, input=stdin if stdin is not None else "")
        assert out.returncode == code, (name, out.returncode, out.stderr[-200:])
        assert "Traceback" not in out.stderr, (name, out.stderr[-300:])


# --- one status, however the result is written --------------------------------

_OUT = "examples/acceptance/out"
_ARRIVAL = lambda name: ["tools/verify_arrival.py", f"{_OUT}/{name}", "--registry", f"{_OUT}/{name}.producer.json",  # noqa: E731
                         "--decider-registry", f"{_OUT}/{name}.decider.json", "--attester-registry", f"{_OUT}/{name}.attester.json"]

#: A command that takes `--json`, on a record, and the code it leaves with.
#: Several codes on purpose: a rule held only on records that exit 0 is held by
#: `return 0`.
EITHER_WAY = [
    (["-m", "dr.verify", f"{_OUT}/record", "--registry", "examples/keys/registry.json"], 1),
    (["-m", "dr.verify", f"{_OUT}/tampered-row", "--registry", "examples/keys/registry.json"], 2),
    (_ARRIVAL("gated"), 0),
    (_ARRIVAL("fabricated"), 2),
    (["tools/rederive.py", "examples/out/ratelimit-production"], 2),
    (["tools/rederive.py", "examples/out/toolgate-production"], 2),
    (["tools/rederive.py", f"{_OUT}/tampered-row"], 2),
]


@pytest.mark.parametrize("argv, code", EITHER_WAY, ids=[" ".join(a[:2] if a[0] == "-m" else a[:1]) + " " + (a[2] if a[0] == "-m" else a[1]).split("/")[-1] for a, _ in EITHER_WAY])
def test_a_command_leaves_with_the_same_code_as_text_and_as_json(argv, code):
    """`tools/rederive.py --json` returned 0 before it looked at its result. A
    record it does not drive left at 2 as text and at 0 as JSON carrying
    `"supported": false`, so a script that asked for JSON and read the status
    was told the re-derivation agreed. Review of 28 November 2026, finding 4,
    measured on `examples/out/ratelimit-production`."""
    if not (ROOT / argv[2 if argv[0] == "-m" else 1]).is_dir():
        pytest.skip("the record is not in this tree")
    text = subprocess.run([sys.executable, *argv], cwd=ROOT, capture_output=True, text=True)
    as_json = subprocess.run([sys.executable, *argv, "--json"], cwd=ROOT, capture_output=True, text=True)
    assert (text.returncode, as_json.returncode) == (code, code), (text.stderr, as_json.stderr)
    json.loads(as_json.stdout)


def test_an_engine_that_is_not_installed_is_said_so_and_is_not_the_tools_fault():
    """With only the verifier's own dependencies installed, which is what the
    reader's job installs, this command's first words on a Cedar record were
    VERIFIER ERROR: ModuleNotFoundError."""
    run = ROOT / "examples" / "cedar" / "out" / "toolcalls-canonical"
    if not run.is_dir():
        pytest.skip("the record is not in this tree")
    # In a process of its own, as every use of `tools.rederive` is (see
    # tests/test_rederive.py). None in sys.modules makes the import raise
    # ModuleNotFoundError whether or not the engine is installed here.
    script = ("import sys; sys.modules['cedarpy'] = None; sys.path.insert(0, '.'); "
              "import tools.rederive as R; raise SystemExit(R.main(sys.argv[1:]))")
    out = subprocess.run([sys.executable, "-c", script, str(run)], cwd=ROOT, capture_output=True, text=True)
    assert out.returncode == 3, (out.returncode, out.stderr)
    assert "cedarpy is not installed" in out.stderr and "nothing was re-derived" in out.stderr, out.stderr
    assert "VERIFIER ERROR" not in out.stderr, out.stderr


# --- a record that could not be read is not a fault in the verifier -----------

_UNREADABLE = {
    "nested past what the reader parses": "[" * 200_000 + "]" * 200_000,
    "not JSON": "{not json",
    "a member named twice": '{"a": 1, "a": 2}',
    "not an object": "[1, 2, 3]",
}
_READERS = {
    "dr.verify": lambda d: ["-m", "dr.verify", str(d), "--registry", "examples/keys/registry.json"],
    "tools/verify_arrival.py": lambda d: ["tools/verify_arrival.py", str(d), "--registry", "examples/keys/registry.json"],
    "dr.stream": lambda d: ["-m", "dr.stream", str(d / "record.json")],
}


@pytest.mark.parametrize("reader", sorted(_READERS))
@pytest.mark.parametrize("what", sorted(_UNREADABLE))
def test_a_record_that_could_not_be_read_is_exit_3_and_not_called_the_verifiers_fault(tmp_path, reader, what):
    """Exit 3 is "nothing was judged", and it has two reasons: the record could
    not be read, and the verifier failed. The second prints VERIFIER ERROR and
    says the fault is the verifier's. A `record.json` nested past what the
    reader parses is the first, and until 28 November 2026 all three commands
    printed the second for it, because `RecursionError` is not a `ValueError`
    and the clause for an unreadable record did not name it."""
    (tmp_path / "record.json").write_text(_UNREADABLE[what])
    out = subprocess.run([sys.executable, *_READERS[reader](tmp_path)], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert out.returncode == 3, (out.returncode, out.stderr[-300:])
    assert "VERIFIER ERROR" not in out.stderr and "Traceback" not in out.stderr, out.stderr[-300:]
    assert "VERDICT" not in out.stdout, out.stdout
    assert len(out.stderr.strip().splitlines()) == 1, out.stderr[-600:]


def test_the_stream_check_says_which_record_its_reader_declined(tmp_path):
    """One record of a sequence past the reader's own limit: nothing about the
    sequence can be said, so it is exit 3, and it is the limit that is named."""
    import os

    (tmp_path / "record.json").write_text("{" + " " * 5000 + "}")
    out = subprocess.run([sys.executable, "-m", "dr.stream", str(tmp_path / "record.json")], cwd=ROOT,
                         capture_output=True, text=True, env=dict(os.environ, DR_MAX_LEDGER_BYTES="100"))
    assert out.returncode == 3, out.stderr
    assert "VERIFIER ERROR" not in out.stderr and "100 bytes this reader reads" in out.stderr, out.stderr
