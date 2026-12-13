"""The manipulations an evaluator should try on a record, each one a subcommand.

    forge.py tamper-row  <run> <seq>                      flip one row's outcome on disk (ALLOW <-> DENY)
    forge.py forge-attestation <run> <seq>                flip the decision inside one decider attestation
    forge.py resign <run> <producer key pem>              re-digest the retained files and sign the record again (the producer can)
    forge.py drop-attestations <run> <seq> [<seq> ...]     remove the attestations for those seqs (a producer trimming the tail)
    forge.py evidence <out.json> <engine> <requests> <agree> [excluded ...]
                                                          write a conformance result object; prints its digest
    forge.py digest <file.json>                           the digest a record names for that result

Nothing here is a verifier feature. These are the things a producer, or
someone holding the producer's output, could do, so that the transcript shows
what the verifier says about each.
"""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from dr.canonical import digest_file, digest_obj  # noqa: E402
from dr.canonical import read_argument, read_named  # noqa: E402
from dr.canonical import ReaderDeclined, write_argument, write_named  # noqa: E402
from dr.signing import sign_record  # noqa: E402
from dr.output import block, document, line  # noqa: E402
from dr import cli  # noqa: E402


def rewrite_jsonl(run, name, fn):
    """`run` is the directory the caller gave and `name` a file in it. They are
    passed as the two things they are: taken as one path and split again, the
    root handed to the reader was whatever directory that path ended in."""
    rows = [json.loads(l) for l in read_named(run, name).decode("utf-8").splitlines() if l.strip()]
    rows = [fn(r) for r in rows]
    write_named(run, name, "".join(json.dumps(r, sort_keys=True) + "\n" for r in rows))


def flip(outcome):
    return "DENY" if outcome == "ALLOW" else "ALLOW"


#: Each command, and the fewest arguments it takes after its name.
COMMANDS = {"tamper-row": 2, "forge-attestation": 2, "resign": 2, "drop-attestations": 2,
            "evidence": 4, "digest": 1}


def main(argv):
    if not argv or argv[0] not in COMMANDS or len(argv) - 1 < COMMANDS[argv[0]]:
        # A command line this tool could not read changed nothing and judged
        # nothing, so it is the shared usage code and not this tool's refusal.
        # With no arguments at all this ended in a traceback at exit 1.
        block(__doc__, to=sys.stderr)
        line("forge.py: error: no such command, or too few arguments for it -- nothing was changed", to=sys.stderr)
        return cli.USAGE_ERROR
    cmd = argv[0]
    if cmd == "tamper-row":
        run, seq = argv[1], int(argv[2])
        rewrite_jsonl(run, "decisions.jsonl", lambda r: dict(r, outcome=flip(r["outcome"])) if r["seq"] == seq else r)
        line(f'row {seq} of {run}: outcome flipped on disk, hashes left as they were')
    elif cmd == "forge-attestation":
        run, seq = argv[1], int(argv[2])
        rewrite_jsonl(run, "attestations.jsonl", lambda a: dict(a, outcome=flip(a["outcome"])) if a["seq"] == seq else a)
        line(f'attestation for seq {seq} of {run}: outcome flipped, signature left as it was')
    elif cmd == "resign":
        run, key = Path(argv[1]), read_argument(Path(argv[2]))
        record = json.loads(read_named(run, "record.json").decode("utf-8"))
        for k in ("payload_hash", "signature"):
            record.pop(k, None)
        record["retained"] = {name: digest_file(run / name, root=run) for name in record["retained"]}
        write_named(run, "record.json", json.dumps(sign_record(record, key), indent=2, sort_keys=True) + "\n")
        line(f"{run}: retained digests recomputed and the record signed again with the producer's key")
    elif cmd == "drop-attestations":
        run, seqs = Path(argv[1]), {int(x) for x in argv[2:]}
        path = run / "attestations.jsonl"
        kept = [l for l in read_named(run, path.name).decode("utf-8").splitlines() if l.strip() and json.loads(l)["seq"] not in seqs]
        write_named(run, path.name, "".join(l + "\n" for l in kept))
        line(f'{run}: attestations for seq {sorted(seqs)} removed')
    elif cmd == "evidence":
        out, engine, requests, agree = argv[1], argv[2], int(argv[3]), int(argv[4])
        excluded = [{"note": x, "reason": "named by the producer"} for x in argv[5:]]
        body = {"corpus": "an example corpus", "engine": engine, "requests": requests, "agree_decision_reason_and_error_presence": agree, "excluded": excluded}
        write_argument(out, json.dumps({"full_corpus": body}, indent=1) + "\n")
        line(digest_obj(body))
    elif cmd == "digest":
        body = json.loads(read_argument(argv[1]).decode("utf-8"))
        line(digest_obj(body.get('full_corpus', body)))
    return 0


#: This tool did not do what was asked, and says why: a write it refuses, or a
#: record whose files are not the shape the command needs.
REFUSED = 2

if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (ReaderDeclined, *cli.NOT_READ) as exc:
        line(f"refused: {type(exc).__name__}: {exc}", to=sys.stderr)
        raise SystemExit(REFUSED)
