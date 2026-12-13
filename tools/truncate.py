"""Delete decisions from a run and re-sign it. The record will verify.

    python3 tools/truncate.py <run dir> <out dir> --drop 3,7,12 --key key.pem

This is not an attack on the format; it is what the format cannot prevent. The
producer holds the key, so the producer chooses what is signed. Drop any rows,
renumber, recompute every hash forward, re-derive the counts from the rows
that remain, sign. Every property the verifier reports holds, because every
property is a statement about the rows that are there.

What this leaves behind is the subject of SPEC.md §13: receipts held by other
parties, witness statements, and stream links, each of which makes a specific
deletion detectable to a specific holder.
"""

from __future__ import annotations

import argparse
import json
import os
import secrets
import shutil
import stat
import sys
from pathlib import Path
from typing import Iterable, List

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from dr import derive  # noqa: E402
from dr.canonical import read_jsonl  # noqa: E402
from dr.canonical import digest_file  # noqa: E402
from dr.canonical import read_named  # noqa: E402
from dr.canonical import read_argument  # noqa: E402
from dr.canonical import write_named  # noqa: E402
from dr.rows import GENESIS, row_hash  # noqa: E402
from dr.signing import sign_record  # noqa: E402
from dr import cli  # noqa: E402
from dr.output import block, document, line  # noqa: E402
#: 0 is a directory written; 2 is a refusal to write one. A refusal used to
#: `raise SystemExit("<message>")` and exit 1, which this tool gives no meaning.
WROTE_A_DIRECTORY, REFUSED = 0, 2


def truncate(run_dir: Path, out_dir: Path, drop: Iterable[int], private_key_pem: bytes) -> Path:
    drop = set(drop)
    if out_dir.exists():
        # It removed it. An output directory a caller named is not this tool's to
        # delete: the name could be a typo for something that matters, and the
        # removal happened before anything was validated. `dr.emit.Run` refuses an
        # existing directory, and so does this.
        cli.refuse(f"{out_dir} is there already; this tool will not remove it", REFUSED)
    # A run holds files and directories. Anything else is refused before the
    # output is created, and a link is copied as a link and never followed.
    # `copytree` follows links by default: measured on 28 November 2026 on a run
    # whose ledger was a link to a file elsewhere, this tool copied that file's
    # bytes into the output, re-signed, and reported success at exit 0.
    for base, dirs, files in os.walk(run_dir):
        for name in dirs + files:
            mode = os.lstat(os.path.join(base, name)).st_mode
            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):
                cli.refuse(f"{os.path.join(base, name)} is not a regular file or a directory; "
                           "a run this tool copies holds only those, so nothing was written", REFUSED)
    # The output is built under a name of this tool's own beside where it will
    # go, and moved there when it is whole. It was built in place: the run was
    # copied to `out_dir` first and edited there, so anything that stopped the
    # edit left the copy behind. Measured on 29 November 2026 with a reader's
    # limit below the record's size: the tool said "nothing was signed" at exit
    # 2 and `out_dir` held the whole original record, valid and not truncated,
    # at the path a caller would look for the truncated one.
    work = out_dir.with_name(f".{out_dir.name}.{secrets.token_hex(8)}.writing")
    try:
        try:
            shutil.copytree(run_dir, work, symlinks=True)
        except OSError as exc:
            # A place the output cannot be made was a traceback at exit 1.
            cli.refuse(f"{out_dir} could not be created: {exc.strerror or exc}; nothing was written", REFUSED)
        _cut_and_sign(work, drop, private_key_pem)
        try:
            os.rename(work, out_dir)
        except OSError as exc:
            cli.refuse(f"{out_dir} could not be created: {exc.strerror or exc}; nothing was written", REFUSED)
    except BaseException:
        # `work` is a name this call made up and a directory it created, so it
        # is this tool's to remove, which a directory a caller named is not.
        shutil.rmtree(work, ignore_errors=True)
        raise
    return out_dir


def _cut_and_sign(out_dir: Path, drop: set, private_key_pem: bytes) -> None:
    """Drop the rows from the copy at `out_dir`, re-chain, and re-sign it."""
    record = json.loads(read_named(out_dir, "record.json").decode("utf-8"))
    ledger = out_dir / record["ledger"]["path"]
    rows = [json.loads(l) for _, l in read_jsonl(ledger, root=out_dir)]
    kept = [r for r in rows if r["seq"] not in drop]
    if not kept:
        cli.refuse("refusing to produce an empty ledger", REFUSED)
    prev = GENESIS
    for i, r in enumerate(kept, start=1):
        r["seq"] = i
        r["prev_hash"] = prev
        r["row_hash"] = row_hash(prev, r)
        prev = r["row_hash"]
    write_named(out_dir, record["ledger"]["path"], "".join(json.dumps(r, sort_keys=True) + "\n" for r in kept))
    inputs = out_dir / "inputs.jsonl"
    if inputs.exists():
        lines = [json.loads(l) for _, l in read_jsonl(inputs, root=out_dir)]
        head = []  # a v2 (keyed) ledger keeps its salt as the first line; the salt is kept
        if lines and set(lines[0]) == {"salt"}:
            head, lines = lines[:1], lines[1:]
        kept_inputs = [x for x in lines if x["seq"] not in drop]
        for i, x in enumerate(kept_inputs, start=1):
            x["seq"] = i
        write_named(out_dir, "inputs.jsonl", "".join(json.dumps(x, sort_keys=True) + "\n" for x in head + kept_inputs))
    for k in ("payload_hash", "signature"):
        record.pop(k, None)
    derived = derive.derive_all(kept)
    record["ledger"]["row_count"] = len(kept)
    record["ledger"]["terminal_hash"] = prev
    record["counts"] = derived["counts"]
    record["policy_digests"] = derived["policy_digests"]
    if "benchmark" in record:
        record["benchmark"] = derived["benchmark"]
    record["retained"] = {name: digest_file(out_dir / name, root=out_dir) for name in record["retained"]}
    write_named(out_dir, "record.json", json.dumps(sign_record(record, private_key_pem), indent=2, sort_keys=True) + "\n")


def main(argv: List[str] | None = None) -> int:
    ap = cli.Parser(description=__doc__.splitlines()[0])
    ap.add_argument("run_dir")
    ap.add_argument("out_dir")
    ap.add_argument("--drop", required=True, help="comma-separated row seqs to delete")
    ap.add_argument("--key", required=True, help="the producer's private key")
    args = ap.parse_args(argv)
    drop = [int(x) for x in args.drop.split(",") if x.strip()]
    out = truncate(Path(args.run_dir), Path(args.out_dir), drop, read_argument(args.key))
    line(f'wrote {out}: dropped rows {sorted(drop)}, renumbered, re-chained, re-signed')
    return 0


if __name__ == "__main__":
    cli.run(main, REFUSED, "nothing was signed")
