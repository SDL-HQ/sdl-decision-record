"""Fetch the outside corpus at its pin, outside the repository, and check each file's digest.

    python3 tools/fetch_outside_corpus.py [DEST]     # default: ../jailbreak_llms beside the repository

Clones the repository examples/gate/outside/PINNED_OUTSIDE.txt names, at the
commit it names, with a sparse checkout of the files it names, checks each
against its digest, and prints the directory to put in OUTSIDE_CORPUS_ROOT.

Nothing of that corpus is in this repository and nothing here copies it in.
Its prompts were written by people on public forums, and the record made from
them is rebuilt outside the tree by examples/gate/outside/run.sh. Rebuilding
needs those files from somewhere: if the repository named in the pin is gone,
the digests in the pin say whether files found elsewhere are the same ones.
"""

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = [line.split() for line in (ROOT / "examples" / "gate" / "outside" / "PINNED_OUTSIDE.txt").read_text(encoding="utf-8").split("\n") if line.strip()]
COMMIT, REPOSITORY = PIN[0][0], PIN[0][1]
FILES = [(line[0], line[1]) for line in PIN[1:]]


def main() -> int:
    dest = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent / "jailbreak_llms"
    if not (dest / ".git").exists():
        subprocess.run(["git", "clone", "--no-checkout", "--filter=blob:none", f"https://github.com/{REPOSITORY}", str(dest)], check=True)
    subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", "--no-cone", "/LICENSE"] + ["/" + path for path, _ in FILES], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", "--quiet", COMMIT], check=True)
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    if head != COMMIT:
        print(f"HEAD is {head}, pinned {COMMIT}", file=sys.stderr)
        return 1
    for path, digest in FILES:
        found = dest / path
        have = "sha256:" + hashlib.sha256(found.read_bytes()).hexdigest() if found.is_file() else "not there"
        if have != digest:
            print(f"{path} is {have}, pinned {digest}", file=sys.stderr)
            return 1
        print(f"{path} {have}")
    print(dest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
