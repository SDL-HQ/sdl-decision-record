"""The policy and the inputs a record retains, as two tools read them.

`tools/rederive.py` and `tools/corpus_coverage.py` are run without the
verifier in their path, so they read a record's files through a reader of
their own, `tools/record_files.py`. That reader held the ledger to the record
and the retained files to the record's digests of them, and stopped there. Two
things followed, both found on 29 November 2026.

It did not hold the files to the rows. A row carries the digest of the policy
it was decided under and of its input. A record can retain a `policy.json`
whose digest no row carries: `dr.verify` fails it, on `retained`. Measured on
the shipped Cedar record with one member added to its policy and the record
re-signed: `tools/rederive.py` printed "outcome agree 40 / 40" at exit 0, about
a policy the rows do not name. With a policy that permits everything retained
in its place it printed 17 / 40 at exit 1, which is as much a result about
another policy.

And it parsed the two files outside every handler, and handed what it parsed
to code that assumed the shape. A retained input nested 120,001 deep, a policy
that is not JSON, a `store` that is a number: each has a digest that matches,
so each got through, and each was printed by the tool's outermost guard as
VERIFIER ERROR, "a fault in the verifier". Over 144 signed records with one
member of the retained policy or inputs damaged, 135 of 576 runs of the two
tools said so.

So this file holds two statements. What a record retains is the rows', or the
tool says it is not and re-derives nothing. And whatever shape it has, it is
the record's: no run says the fault is the tool's.

The second is held with a table of damage and not a list of sites, in two
forms. In the first the record's digest of the file is brought up to date and
nothing else, which is what the reader's own checks see. In the second the
rows are re-chained and the record re-signed over the damaged file, as a
producer who meant it would, so the file is the rows' and the tool goes on to
read it.

Breaking this: in `tools/record_files.py` do not call `_held_to_the_rows`;
parse `policy.json` outside the handler; in `tools/rederive.py` let a KeyError
from the record's policy reach the outer guard.
"""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from dr import derive  # noqa: E402
from dr.canonical import digest_file, digest_obj  # noqa: E402
from dr.rows import GENESIS, is_keyed_digest, keyed_input_digest, row_hash  # noqa: E402
from dr.signing import sign_record  # noqa: E402

CEDAR = ROOT / "examples" / "cedar" / "out" / "toolcalls-canonical"
KEY = ROOT / "examples" / "keys" / "example-signing-key.pem"
DEEP = "[" * 120_001 + "]" * 120_001

pytestmark = pytest.mark.skipif(not CEDAR.is_dir(), reason="the shipped Cedar record is not in this tree")


def _signed(d: Path, record: dict) -> None:
    record["retained"] = {name: digest_file(d / name, root=d) for name in record["retained"]}
    (d / "record.json").write_text(json.dumps(sign_record(record, KEY.read_bytes()), indent=2, sort_keys=True) + "\n")


def _rows_made_to_agree(d: Path, record: dict) -> bool:
    """Re-chain the rows over the policy and inputs now in `d`, as a producer
    who signed that policy and those inputs would have. False when the files
    are not something rows can be chained over at all."""
    try:
        policy = json.loads((d / "policy.json").read_text())
        lines = [json.loads(l) for l in (d / "inputs.jsonl").read_text().splitlines() if l.strip()]
        under = digest_obj(policy)
    except (ValueError, RecursionError):
        return False
    salt = bytes.fromhex(lines[0]["salt"]) if lines and isinstance(lines[0], dict) and set(lines[0]) == {"salt"} else None
    body = lines[1:] if salt is not None else lines
    ledger = d / record["ledger"]["path"]
    rows = [json.loads(l) for l in ledger.read_text().splitlines() if l.strip()]
    if len(body) != len(rows):
        return False
    prev = GENESIS
    for row, item in zip(rows, body):
        if not isinstance(item, dict) or "input" not in item or item.get("seq") != row["seq"]:
            return False
        try:
            row["input_digest"] = keyed_input_digest(salt, item["input"]) if is_keyed_digest(row["input_digest"]) else digest_obj(item["input"])
        except ValueError:
            return False
        row["policy_digest"] = under
        row["prev_hash"] = prev
        row["row_hash"] = prev = row_hash(prev, row)
    ledger.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    derived = derive.derive_all(rows)
    record["ledger"]["terminal_hash"] = prev
    record["counts"], record["policy_digests"] = derived["counts"], derived["policy_digests"]
    return True


def _a_record(tmp: Path, name: str, file: str, content: str, *, rows_agree: bool = False):
    d = tmp / name
    shutil.copytree(CEDAR, d)
    (d / file).write_text(content)
    record = json.loads((d / "record.json").read_text())
    for k in ("payload_hash", "signature"):
        record.pop(k, None)
    if rows_agree and not _rows_made_to_agree(d, record):
        shutil.rmtree(d)
        return None
    _signed(d, record)
    return d


def _damaged_policies():
    policy = json.loads((CEDAR / "policy.json").read_text())
    yield "deep", DEEP
    yield "not-json", "{not json"
    for name, value in [("a-list", [1, 2]), ("a-number", 7), ("a-string", "x"), ("null", None), ("empty", {})]:
        yield name, json.dumps(value)
    for member in policy:
        for kind, value in [("a-number", 7), ("a-list", [1]), ("an-object", {"a": 1}), ("null", None), ("a-string", "x\ny")]:
            yield f"{member}-is-{kind}", json.dumps({**policy, member: value})
        yield f"{member}-missing", json.dumps({k: v for k, v in policy.items() if k != member})


def _damaged_inputs():
    text = (CEDAR / "inputs.jsonl").read_text()
    lines = text.splitlines()
    at = next(i for i, l in enumerate(lines) if '"seq"' in l)
    base = json.loads(lines[at])

    def with_line(line: str) -> str:
        return "\n".join(lines[:at] + [line] + lines[at + 1:]) + "\n"

    yield "an-input-deep", with_line('{"seq": %d, "input": %s}' % (base["seq"], DEEP))
    yield "not-json", "{not json\n" + text
    for name, value in [("a-line-is-a-list", [1, 2]), ("a-line-is-a-number", 7), ("a-line-is-null", None)]:
        yield name, json.dumps(value) + "\n" + text
    for name, entry in [("no-input", {"seq": base["seq"]}), ("input-a-number", {**base, "input": 7}), ("input-a-list", {**base, "input": [1]}),
                        ("input-null", {**base, "input": None}), ("input-empty", {**base, "input": {}}),
                        ("seq-a-string", {**base, "seq": "1"}), ("seq-a-list", {**base, "seq": [1]}), ("seq-null", {**base, "seq": None})]:
        yield name, with_line(json.dumps(entry))
    for member in base["input"]:
        for kind, value in [("a-number", 7), ("a-list", [1]), ("null", None), ("a-string", "x"), ("an-object", {"a": {"b": 1}})]:
            yield f"input.{member}-is-{kind}", with_line(json.dumps({**base, "input": {**base["input"], member: value}}))
        yield f"input.{member}-missing", with_line(json.dumps({**base, "input": {k: v for k, v in base["input"].items() if k != member}}))


#: Run a tool's `main` over many records in one process and report each exit
#: and what it wrote. `tools.rederive` is driven out of process as every use of
#: it is: importing it refuses `emitters.*` for the life of the process.
DRIVER = """
import contextlib, io, json, sys
sys.path.insert(0, '.')
import importlib
tool = importlib.import_module(sys.argv[1])
modes = json.loads(sys.argv[2])
out = {}
for d in sys.stdin.read().split():
    for mode in modes:
        o, e = io.StringIO(), io.StringIO()
        argv = [a.replace('@', d) for a in mode]
        try:
            with contextlib.redirect_stdout(o), contextlib.redirect_stderr(e):
                code = tool.main(argv)
        except SystemExit as exc:
            code = exc.code
        except BaseException as exc:
            code = 'raised ' + type(exc).__name__
        out[d.rsplit('/', 1)[-1] + ' ' + ' '.join(mode)] = [code, (o.getvalue() + e.getvalue())[-500:]]
print(json.dumps(out))
"""

TOOLS = {
    "tools.rederive": [["@"], ["--steps", "@"], ["@", "--json"]],
    "tools.corpus_coverage": [["@", "--corpus", "@"]],       # the corpus is not reached: the record is read first
}


def _driven(tool: str, records) -> dict:
    p = subprocess.run([sys.executable, "-c", DRIVER, tool, json.dumps(TOOLS[tool])], cwd=ROOT, capture_output=True, text=True,
                       input="\n".join(str(r) for r in records), timeout=900)
    assert p.returncode == 0, p.stderr[-1500:]
    return json.loads(p.stdout)


#: Built once and kept, and not a fixture: these records are made with the code
#: under test, and a fixture that raises is an ERROR, which the mutation run
#: refuses as a suite that did not run. From a test's body it is a failure.
_BUILT: dict = {}


def the_damaged(tmp_path_factory):
    """Every damaged record, in both forms: (as the digests see it, as the rows see it)."""
    if "damaged" not in _BUILT:
        _BUILT["damaged"] = _all_the_damage(tmp_path_factory.mktemp("damaged"))
    return _BUILT["damaged"]


def _all_the_damage(tmp):
    by_digest, by_rows = [], []
    for file, variants in (("policy.json", _damaged_policies()), ("inputs.jsonl", _damaged_inputs())):
        for name, content in variants:
            by_digest.append(_a_record(tmp, f"digest.{file.split('.')[0]}.{name}", file, content))
            consistent = _a_record(tmp, f"rows.{file.split('.')[0]}.{name}", file, content, rows_agree=True)
            if consistent is not None:
                by_rows.append(consistent)
    return by_digest, by_rows


def test_the_table_of_damage_is_not_a_small_one(tmp_path_factory):
    by_digest, by_rows = the_damaged(tmp_path_factory)
    assert len(by_digest) >= 90 and len(by_rows) >= 80, (len(by_digest), len(by_rows))


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_no_shape_of_what_a_record_retains_is_called_the_tools_fault(tmp_path_factory, tool):
    by_digest, by_rows = the_damaged(tmp_path_factory)
    results = _driven(tool, by_digest + by_rows)
    assert len(results) == (len(by_digest) + len(by_rows)) * len(TOOLS[tool])
    blamed = {k: v for k, v in results.items() if "VERIFIER ERROR" in v[1] or "Traceback" in v[1] or isinstance(v[0], str)}
    assert not blamed, f"{len(blamed)} of {len(results)}; the first: {sorted(blamed.items())[:3]}"
    # 3 is "nothing was done", and the one reason left for it here is an engine
    # that is not installed, which is the machine and is said in those words.
    odd = {k: v for k, v in results.items() if v[0] not in (0, 1, 2) and "is not installed" not in v[1]}
    assert not odd, sorted(odd.items())[:3]


@pytest.mark.parametrize("tool", sorted(TOOLS))
def test_a_file_the_rows_do_not_cover_is_refused_before_it_is_read_for_what_it_says(tmp_path_factory, tool):
    """In the first form only the record's digest of the file was brought up to
    date. No row carries the digest of that policy or that input, so every one
    is refused as not the rows', at the tool's code for a record it does not
    drive, and none is re-derived or measured."""
    by_digest, _ = the_damaged(tmp_path_factory)
    results = _driven(tool, by_digest)
    assert {v[0] for v in results.values()} == {2}, sorted((k, v[0]) for k, v in results.items() if v[0] != 2)[:5]


def test_a_policy_or_an_input_line_that_is_not_an_object_is_said_to_be_that(tmp_path_factory):
    """Refused by name, before anything asks it for a member: a policy that is a
    list which the rows do carry the digest of, and an inputs line that is one."""
    by_digest, by_rows = the_damaged(tmp_path_factory)
    wanted = [d for d in by_rows if d.name == "rows.policy.a-list"] + [d for d in by_digest if d.name == "digest.inputs.a-line-is-a-list"]
    assert len(wanted) == 2, [d.name for d in wanted]
    for key, (code, said) in _driven("tools.rederive", wanted).items():
        assert code == 2 and "is not a JSON object" in said, (key, code, said)


def test_a_retained_file_that_cannot_be_parsed_is_said_to_be_that(tmp_path_factory):
    """The reader says so itself, about the file. Without its own clause the
    tools' handler for an unexpected shape still catches the exception, and
    what the reader is told is the name of a Python exception."""
    by_digest, _ = the_damaged(tmp_path_factory)
    wanted = [d for d in by_digest if d.name in ("digest.policy.deep", "digest.policy.not-json", "digest.inputs.an-input-deep", "digest.inputs.not-json")]
    assert len(wanted) == 4, [d.name for d in wanted]
    for tool in sorted(TOOLS):
        for key, (code, said) in _driven(tool, wanted).items():
            assert code == 2 and "cannot be read as JSON" in said, (tool, key, code, said)


def _one(tmp_path, name, file, change):
    d = _a_record(tmp_path, name, file, change((CEDAR / file).read_text()))
    return subprocess.run([sys.executable, "tools/rederive.py", str(d)], cwd=ROOT, capture_output=True, text=True, timeout=120)


def test_a_retained_policy_that_is_not_the_rows_policy_is_not_rederived(tmp_path):
    """One member added to the policy and the record re-signed. The policy
    evaluates as before, so at 2d3dabd, and on the public tree, the tool printed
    "outcome agree 40 / 40" at exit 0. `dr.verify` fails the same record."""
    p = _one(tmp_path, "one-member-added", "policy.json", lambda t: json.dumps({**json.loads(t), "note": "x"}))
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert "is not the policy its rows were decided under" in p.stdout + p.stderr
    assert "outcome agree" not in p.stdout


def test_a_retained_input_that_is_not_its_rows_input_is_not_rederived(tmp_path):
    def swap_two(text: str) -> str:
        lines = text.splitlines()
        a, b = [i for i, l in enumerate(lines) if '"seq"' in l][:2]
        first, second = json.loads(lines[a]), json.loads(lines[b])
        first["input"], second["input"] = second["input"], first["input"]
        lines[a], lines[b] = json.dumps(first), json.dumps(second)
        return "\n".join(lines) + "\n"

    p = _one(tmp_path, "two-inputs-swapped", "inputs.jsonl", swap_two)
    assert p.returncode == 2, (p.returncode, p.stdout, p.stderr)
    assert "is not the one its row's digest is over" in p.stdout + p.stderr


def test_the_shipped_record_is_held_to_its_rows_and_still_read(tmp_path):
    """The premise: the reader refuses none of this for the record as shipped."""
    from tools.record_files import the_records_own

    record, rows, policy, lines = the_records_own(CEDAR)
    assert len(rows) == record["ledger"]["row_count"] and isinstance(policy, dict) and len(lines) >= len(rows)


# --- one policy is retained, and it is every row's or the tool has no report ----
#
# Review of 30 November 2026, on 3c31b0c: the check above took a retained policy
# whose digest is one of those the rows carry. A record's rows can carry two.
# `tools/rederive.py` then evaluated every row with the one policy, and
# `tools/corpus_coverage.py` took its policy dimensions from it, so each
# reported on rows decided under a policy it did not have: "outcome agree
# 40 / 40" at exit 0 for a record half of whose rows name another policy, here
# and on the public tree.
#
# Breaking this: in `_held_to_the_rows`, accept a policy that is one of several
# the rows carry.

def _re_signed_over(d: Path, change) -> None:
    """Apply `change(rows, lines)` to the ledger's rows, re-chain and re-sign."""
    record = json.loads((d / "record.json").read_text())
    for k in ("payload_hash", "signature"):
        record.pop(k, None)
    ledger = d / record["ledger"]["path"]
    rows = [json.loads(l) for l in ledger.read_text().splitlines() if l.strip()]
    lines = [json.loads(l) for l in (d / "inputs.jsonl").read_text().splitlines() if l.strip()]
    change(rows, lines)
    prev = GENESIS
    for row in rows:
        row["prev_hash"] = prev
        row["row_hash"] = prev = row_hash(prev, row)
    ledger.write_text("".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))
    derived = derive.derive_all(rows)
    record["ledger"]["terminal_hash"] = prev
    record["counts"], record["policy_digests"] = derived["counts"], derived["policy_digests"]
    _signed(d, record)


def _half_under_another_policy(tmp_path: Path) -> Path:
    d = tmp_path / "two-policies"
    shutil.copytree(CEDAR, d)

    def change(rows, _lines):
        for row in rows[len(rows) // 2:]:
            row["policy_digest"] = digest_obj({"a policy": "that nobody retained"})

    _re_signed_over(d, change)
    return d


def test_a_policy_that_is_only_some_rows_policy_is_not_the_runs(tmp_path):
    from tools.record_files import NotTheRecords, the_records_own

    d = _half_under_another_policy(tmp_path)
    with pytest.raises(NotTheRecords, match="decided under 2 policies and the record retains one: 20 of the 40 rows"):
        the_records_own(d)
    for tool in sorted(TOOLS):
        for key, (code, said) in _driven(tool, [d]).items():
            assert code == 2, (tool, key, code, said)
            assert "decided under 2 policies" in said and "outcome agree" not in said, (tool, key, said)
            assert "VERIFIER ERROR" not in said and "Traceback" not in said, (tool, key, said)


# --- a keyed record is re-derived as what it is ---------------------------------
#
# The same review, of code older than this branch: for a keyed record every
# input of which is its row's, `tools/rederive.py` compared each input's plain
# digest with the row's keyed one and printed "input digests all match False",
# and `--steps` took the salt line for an input and refused the record.

def _keyed(tmp_path: Path) -> Path:
    d = tmp_path / "keyed"
    shutil.copytree(CEDAR, d)
    salt = bytes(range(32))
    lines = [json.loads(l) for l in (d / "inputs.jsonl").read_text().splitlines() if l.strip()]
    (d / "inputs.jsonl").write_text(json.dumps({"salt": salt.hex()}) + "\n" + "".join(json.dumps(l, sort_keys=True) + "\n" for l in lines))

    def change(rows, _lines):
        for row, item in zip(rows, lines):
            row["v"] = 2
            row["input_digest"] = keyed_input_digest(salt, item["input"])

    _re_signed_over(d, change)
    return d


def test_the_steps_report_of_a_keyed_record_counts_its_inputs_and_not_its_salt(tmp_path):
    d = _keyed(tmp_path)
    p = subprocess.run([sys.executable, "tools/rederive.py", "--steps", str(d)], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, (p.returncode, p.stdout[-300:], p.stderr[-300:])
    assert "rows=40" in p.stdout.splitlines()[0], p.stdout.splitlines()[0]
    plain = subprocess.run([sys.executable, "tools/rederive.py", "--steps", str(CEDAR)], cwd=ROOT, capture_output=True, text=True, timeout=120)
    # The same inputs, so the same report but for the name of the directory.
    assert p.stdout.splitlines()[1:] == plain.stdout.splitlines()[1:]


def test_a_keyed_records_inputs_are_compared_with_the_digest_its_rows_carry(tmp_path):
    pytest.importorskip("cedarpy")
    d = _keyed(tmp_path)
    p = subprocess.run([sys.executable, "tools/rederive.py", str(d), "--json"], cwd=ROOT, capture_output=True, text=True, timeout=120)
    assert p.returncode == 0, (p.returncode, p.stdout[-300:], p.stderr[-300:])
    res = json.loads(p.stdout)
    assert res["input_digests_all_match"] is True, {k: v for k, v in res.items() if k != "rows"}
    assert res["rows"] == 40 and all(r["input_digest_matches"] for r in res["per_row"])
