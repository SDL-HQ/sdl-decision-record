"""Fetch Microsoft's Agent Governance Toolkit examples at the pinned commit, outside the repository, and check their digest.

    python3 tools/fetch_agt.py [DEST]     # default: ../agent-governance-toolkit beside the repository

Clones microsoft/agent-governance-toolkit (MIT; the LICENSE file is kept
beside the examples) at the commit in examples/acs/PINNED_AGT.txt with a
sparse checkout of policy-engine/examples, and prints the directory to put in
AGT_EXAMPLES_ROOT. examples/acs/build_inputs.py reads it, to derive the
policies and inputs committed under examples/acs: a reader replaying those
records needs the OPA engine and nothing from this clone.

The checkout also holds one file from outside the examples: the corpus
examples/gate/PINNED_AGT_CORPUS.txt names, with its digest, which
examples/gate/build_agt_smoke.py reads. It is checked here and is not part of
the examples digest.
"""

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = (ROOT / "examples" / "acs" / "PINNED_AGT.txt").read_text().split()
COMMIT, SUBTREE = PIN[0], PIN[1]
CORPUS, CORPUS_DIGEST = (ROOT / "examples" / "gate" / "PINNED_AGT_CORPUS.txt").read_text().split()[:2]


def main() -> int:
    dest = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent / "agent-governance-toolkit"
    if not (dest / ".git").exists():
        subprocess.run(["git", "clone", "--no-checkout", "--filter=blob:none", "https://github.com/microsoft/agent-governance-toolkit", str(dest)], check=True)
    # Every time, and not only on the first clone: a checkout made before the corpus was pinned gains the file.
    subprocess.run(["git", "-C", str(dest), "sparse-checkout", "set", "--no-cone", SUBTREE, "/LICENSE", "/" + CORPUS], check=True)
    subprocess.run(["git", "-C", str(dest), "checkout", "--quiet", COMMIT], check=True)
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    if head != COMMIT:
        print(f"HEAD is {head}, pinned {COMMIT}", file=sys.stderr)
        return 1
    root = dest / SUBTREE
    files = sorted(f for f in root.glob("**/*") if f.is_file())
    h = hashlib.sha256()
    for f in files:
        h.update(str(f.relative_to(root)).encode())
        h.update(f.read_bytes())
    print(f"{len(files)} files, examples digest sha256:{h.hexdigest()}")
    corpus = dest / CORPUS
    have = "sha256:" + hashlib.sha256(corpus.read_bytes()).hexdigest() if corpus.is_file() else "not there"
    if have != CORPUS_DIGEST:
        print(f"{CORPUS} is {have}, pinned {CORPUS_DIGEST}", file=sys.stderr)
        return 1
    print(f"corpus {CORPUS} {have}")
    print(root)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
