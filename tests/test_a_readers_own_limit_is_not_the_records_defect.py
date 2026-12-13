"""A file this reader declined to read leaves properties unknown, at exit 1.

`DR_MAX_LEDGER_BYTES` is the reader's own budget. Lowering it says nothing about
the record, so it may not produce a verdict about the record and may not deny a
verdict either.

It did both, in turn. While `LedgerTooLarge` was a `ValueError` the handler for a
supplied file caught it and a valid record read `retained: failed` at exit 2, on
nothing but a lowered limit: a document reported as defective for a check it was
never given. Moving the class out of `ValueError` fixed that and produced the
mirror image: the refusal escaped every per-property handler, reached the
command's guard and exited 3, "a fault in the verifier ... nothing was judged",
which denies a verdict on the whole run for the same reason.

What a reader sees now: every property that depended on the unread file is
unknown, the limit is named in the detail, and the verdict is NOT ESTABLISHED at
exit 1. Unknown is not a pass and not a failure, which is the rule this is an
instance of.

Breaking this: catch ReaderDeclined in SUPPLIED_FILE_FAULTS again; let it reach
the command's guard; report it as failed.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
RECORD = ROOT / "examples" / "acceptance" / "out" / "record"
REGISTRY = ROOT / "examples" / "keys" / "registry.json"

SIZES = {p.name: p.stat().st_size for p in RECORD.glob("*") if p.is_file()} if RECORD.is_dir() else {}

#: A limit one byte under each file's size, so each parameter stops exactly that
#: file and the ones larger than it. Derived rather than written down: 20000 was
#: in the first version of this file and stopped nothing, because the largest
#: file here is 11,555 bytes, so the test passed on a run where no read was
#: declined at all.
LIMITS = sorted({max(1, n - 1) for n in SIZES.values()})


def _verify(limit=None):
    env = dict(os.environ)
    if limit is not None:
        env["DR_MAX_LEDGER_BYTES"] = str(limit)
    else:
        env.pop("DR_MAX_LEDGER_BYTES", None)
    return subprocess.run([sys.executable, "-m", "dr.verify", str(RECORD),
                           "--registry", str(REGISTRY)],
                          cwd=ROOT, capture_output=True, text=True, env=env)


@pytest.fixture(autouse=True)
def _needs_the_record():
    if not RECORD.is_dir():
        pytest.skip("the acceptance record is not in this tree")


@pytest.mark.parametrize("limit", LIMITS)
def test_a_lowered_limit_gives_a_verdict_and_not_a_fault(limit):
    """The smallest stops record.json, which every property depends on; each
    larger one stops the next file up. Every one is the reader's own budget and
    none is a fault of this verifier."""
    out = _verify(limit)
    assert out.returncode == 1, (limit, out.returncode, out.stdout, out.stderr)
    assert "VERDICT: NOT ESTABLISHED" in out.stdout, out.stdout
    assert "VERIFIER ERROR" not in out.stderr, out.stderr
    assert "UNKNOWN" in out.stdout, out.stdout


@pytest.mark.parametrize("limit", LIMITS)
def test_the_limit_is_named_so_a_reader_can_act_on_it(limit):
    out = _verify(limit)
    assert f"{limit} bytes this reader reads" in out.stdout, out.stdout
    assert "DR_MAX_LEDGER_BYTES" in out.stdout, out.stdout


@pytest.mark.parametrize("limit", LIMITS)
def test_no_property_is_failed_on_a_lowered_limit(limit):
    """The first symptom: `retained: failed` at exit 2 on a valid record."""
    out = _verify(limit)
    failed = [l for l in out.stdout.splitlines() if l.strip().startswith("FAILED")]
    assert not failed, (limit, failed)


def test_the_default_limit_is_not_reachable_by_this_record():
    """The other side: the budget is 256 MiB and the largest file here is a few
    kilobytes, so nothing above is reachable without a reader lowering it."""
    out = _verify(None)
    assert "this reader reads" not in out.stdout, out.stdout
    assert out.returncode in (0, 1, 2), out.returncode
    assert max(SIZES.values()) < 256 * 1024 * 1024


# --- the second verifier, and the files a reader hands either one ------------
#
# Everything above runs `dr.verify` on one record and lowers the limit under
# the files in its directory. Review of 28 November 2026 found what that does
# not reach: `tools/verify_arrival.py`, which reads `record.json` a second time
# and under the smallest limit above said "a fault in the verifier" at exit 3
# where `dr.verify` said NOT ESTABLISHED at exit 1; and the files a reader
# names on the command line, where a registry or a receipt past the limit had
# no handler and the decider registry had one that did not return.

OUT = ROOT / "examples" / "acceptance" / "out"
GATED = OUT / "gated"
GATED_ARGS = ["--registry", str(OUT / "gated.producer.json"), "--decider-registry", str(OUT / "gated.decider.json"),
              "--attester-registry", str(OUT / "gated.attester.json"), "--arrival-log", str(OUT / "gated.attester-log.jsonl")]
GATED_LIMITS = sorted({max(1, p.stat().st_size - 1) for p in GATED.glob("*") if p.is_file()}) if GATED.is_dir() else []


def _run(command, args, limit):
    env = dict(os.environ, DR_MAX_LEDGER_BYTES=str(limit))
    return subprocess.run([sys.executable, *command, *args], cwd=ROOT, capture_output=True, text=True, env=env)


def _lines(out, state):
    return [l for l in out.stdout.splitlines() if l.strip().startswith(state)]


@pytest.mark.parametrize("limit", GATED_LIMITS)
def test_the_arrival_verifier_gives_a_verdict_on_a_lowered_limit(limit):
    out = _run(["tools/verify_arrival.py"], [str(GATED), *GATED_ARGS], limit)
    assert out.returncode == 1, (limit, out.returncode, out.stdout, out.stderr)
    assert "VERIFIER ERROR" not in out.stderr and "Traceback" not in out.stderr, out.stderr
    assert not _lines(out, "FAILED"), (limit, _lines(out, "FAILED"))
    assert any(f"{limit} bytes this reader reads" in l for l in _lines(out, "UNKNOWN")), out.stdout


def test_the_arrival_verifier_is_established_at_the_default_limit():
    """The premise of the test above: nothing in it is unknown for another reason."""
    env = {k: v for k, v in os.environ.items() if k != "DR_MAX_LEDGER_BYTES"}
    out = subprocess.run([sys.executable, "tools/verify_arrival.py", str(GATED), *GATED_ARGS],
                         cwd=ROOT, capture_output=True, text=True, env=env)
    assert out.returncode == 0, (out.stdout, out.stderr)


#: A limit every file in these runs is under, and one file that is over it.
SUPPLIED_LIMIT = 20_000
HOUR1, HOUR2 = ROOT / "examples" / "out" / "stream-hour1", ROOT / "examples" / "out" / "stream-hour2"
KEYS = ROOT / "examples" / "keys"

#: (what is run, its arguments with every file as it should be, the option given
#: the file over the limit, the property that needed it)
SUPPLIED = [
    (["-m", "dr.verify"], [str(RECORD), "--registry", str(REGISTRY)], "--registry", "signing_trust"),
    (["-m", "dr.verify"], [str(RECORD), "--registry", str(REGISTRY), "--decider-registry", str(KEYS / "deciders.json")], "--decider-registry", "invocation"),
    (["-m", "dr.verify"], [str(RECORD), "--registry", str(REGISTRY), "--receipt", str(OUT / "receipts" / "receipt-000001.json")], "--receipt", "receipts"),
    (["-m", "dr.verify"], [str(RECORD), "--registry", str(REGISTRY), "--witness", str(OUT / "self-witness.json"), "--witness-registry", str(KEYS / "witnesses.json")], "--witness", "witness"),
    (["-m", "dr.verify"], [str(RECORD), "--registry", str(REGISTRY), "--witness", str(OUT / "self-witness.json"), "--witness-registry", str(KEYS / "witnesses.json")], "--witness-registry", "witness"),
    (["-m", "dr.verify"], [str(HOUR2), "--registry", str(REGISTRY), "--prior", str(HOUR1 / "record.json")], "--prior", "stream"),
    (["tools/verify_arrival.py"], [str(GATED), *GATED_ARGS], "--registry", "signing_trust"),
    (["tools/verify_arrival.py"], [str(GATED), *GATED_ARGS], "--decider-registry", "invocation"),
    (["tools/verify_arrival.py"], [str(GATED), *GATED_ARGS], "--attester-registry", "arrival"),
    (["tools/verify_arrival.py"], [str(GATED), *GATED_ARGS], "--arrival-log", "arrival"),
]


@pytest.mark.parametrize("command, args, option, needs", SUPPLIED, ids=[f"{c[-1]} {o}" for c, _, o, _ in SUPPLIED])
def test_a_file_the_reader_names_that_is_over_the_limit_leaves_its_property_unknown(tmp_path, command, args, option, needs):
    over = tmp_path / "over-the-limit.json"
    over.write_text('{"keys": []' + " " * (SUPPLIED_LIMIT + 100) + "}\n")
    args = list(args)
    at = args.index(option) + 1
    largest = max(Path(a).stat().st_size for a in args[1:] if Path(a).is_file())
    assert largest < SUPPLIED_LIMIT, largest          # so nothing else is declined
    before = _run(command, args, SUPPLIED_LIMIT)
    args[at] = str(over)
    out = _run(command, args, SUPPLIED_LIMIT)
    assert out.returncode == 1, (out.returncode, out.stdout, out.stderr)
    assert "VERIFIER ERROR" not in out.stderr and "Traceback" not in out.stderr, out.stderr
    line = next(l for l in out.stdout.splitlines() if l.split()[1:2] == [needs] or l.split()[2:3] == [needs])
    assert line.strip().startswith("UNKNOWN") and "this reader reads" in line, line
    # A reader's limit fails nothing that had not failed with the file read.
    assert set(_lines(out, "FAILED")) <= set(_lines(before, "FAILED")), (_lines(out, "FAILED"), _lines(before, "FAILED"))


# --- every command a reader runs, under the reader's limit ----------------------
#
# The two verifiers leave a property unknown and still give a verdict. The
# other tools have no property to leave unknown: with a file they need past
# the limit they have nothing to report, and say so. What none of them may say
# is that the fault is the tool's. Review of 29 November 2026, on 1a06141:
# `tools/rederive.py`, in each of its three modes, and
# `tools/corpus_coverage.py` printed VERIFIER ERROR: LedgerTooLarge on a
# shipped bundle under a 1,000 byte limit. They were the two whose outermost
# handler had no clause for it, and no test ran any of these under a limit.

CEDAR = ROOT / "examples" / "cedar" / "out" / "toolcalls-canonical"
WITNESS_KEY = ROOT / "examples" / "keys" / "witness-key.pem"
SIGNING_KEY = ROOT / "examples" / "keys" / "example-signing-key.pem"

#: name -> the command, given a scratch directory for the two that write.
EVERY_READER_COMMAND = {
    "dr.verify": lambda tmp: ["-m", "dr.verify", str(RECORD), "--registry", str(REGISTRY)],
    "dr.verify --json": lambda tmp: ["-m", "dr.verify", str(RECORD), "--registry", str(REGISTRY), "--json"],
    "tools/verify_arrival.py": lambda tmp: ["tools/verify_arrival.py", str(GATED), *GATED_ARGS],
    "dr.stream": lambda tmp: ["-m", "dr.stream", str(HOUR1 / "record.json"), str(HOUR2 / "record.json")],
    "dr.witness": lambda tmp: ["-m", "dr.witness", str(RECORD / "record.json"), "--key", str(WITNESS_KEY), "--key-id", "k",
                               "--witnessed-at", "2026-11-29T00:00:00Z"],
    "tools/rederive.py": lambda tmp: ["tools/rederive.py", str(CEDAR)],
    "tools/rederive.py --steps": lambda tmp: ["tools/rederive.py", "--steps", str(CEDAR)],
    "tools/rederive.py --json": lambda tmp: ["tools/rederive.py", str(CEDAR), "--json"],
    "tools/corpus_coverage.py": lambda tmp: ["tools/corpus_coverage.py", str(CEDAR), "--corpus", str(tmp)],
    "tools/check_canonical_identity.py": lambda tmp: ["tools/check_canonical_identity.py", str(CEDAR)],
    "tools/truncate.py": lambda tmp: ["tools/truncate.py", str(RECORD), str(tmp / "out"), "--drop", "1", "--key", str(SIGNING_KEY)],
    "examples/acceptance/forge.py": lambda tmp: ["examples/acceptance/forge.py", "tamper-row", str(tmp / "copy"), "1"],
    "examples/cedar/compare.py": lambda tmp: ["examples/cedar/compare.py", str(CEDAR / "inputs.jsonl"), str(CEDAR)],
}


@pytest.mark.parametrize("limit", [100, 1000])
@pytest.mark.parametrize("name", sorted(EVERY_READER_COMMAND))
def test_no_command_calls_a_file_past_the_readers_limit_its_own_fault(tmp_path, name, limit):
    import shutil

    shutil.copytree(RECORD, tmp_path / "copy")
    before = (tmp_path / "copy" / "decisions.jsonl").read_bytes()
    out = _run([], EVERY_READER_COMMAND[name](tmp_path), limit)
    said = out.stdout + out.stderr
    assert "VERIFIER ERROR" not in said and "Traceback" not in said, said[-600:]
    assert f"{limit} bytes this reader reads" in said, said[-600:]
    # A read that was declined is never a pass, and never this tool's verdict
    # that something failed: 1 from a verifier, 2 or 3 from a tool that could
    # not read what it was given.
    assert out.returncode in (1, 2, 3), (out.returncode, said[-300:])
    assert "VERDICT: ESTABLISHED" not in said and "VERDICT: FAILED" not in said, said[-300:]
    assert (tmp_path / "copy" / "decisions.jsonl").read_bytes() == before      # and nothing was written
    # `tools/truncate.py` said "nothing was signed" and left the whole original
    # record at the output path, where the truncated one was asked for.
    assert sorted(p.name for p in tmp_path.iterdir()) == ["copy"]
