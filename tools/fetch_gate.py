"""Fetch SIR's gate at the pinned release, outside the repository, and check what was fetched.

    python3 tools/fetch_gate.py [DEST]     # default: ../sir-firewall-gate beside the repository

Clones SDL-HQ/sir-firewall (MIT; the LICENSE file is in the clone) at the tag
in examples/gate/PINNED_GATE.txt, checks that the tag resolved to the pinned
commit, and prints the command that installs it. The gate is not vendored and
is not a package dependency: it decides nothing unless it is installed from a
complete checkout with `pip install -e`, because it reads its policy, its
packs and its suites from the checkout (its README says so). Installed any
other way it blocks every input, and emitters/sir.py refuses to be built on
it. The command printed has --no-deps: the gate's decisions need
`cryptography`, which this repository needs already, and its other declared
dependencies are for its own tests.

The commit is the digest: a git commit id covers every file of the tree it
names. The second line printed is the digest emitters/sir.py computes over
the package's source, which is what a record made with this gate names.
"""

import hashlib
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PIN = (ROOT / "examples" / "gate" / "PINNED_GATE.txt").read_text().split()
COMMIT, TAG = PIN[0], PIN[1]
PACKAGE = Path("src") / "sir_firewall"


def source_digest(package: Path) -> str:
    """The same digest emitters/sir.py computes: every .py file of the package, by relative name and content."""
    h = hashlib.sha256()
    for f in sorted(package.rglob("*.py")):
        h.update(f.relative_to(package).as_posix().encode("utf-8") + b"\0")
        h.update(hashlib.sha256(f.read_bytes()).digest())
    return "sha256:" + h.hexdigest()


def main() -> int:
    dest = Path(sys.argv[1]) if len(sys.argv) > 1 else ROOT.parent / "sir-firewall-gate"
    if not (dest / ".git").exists():
        subprocess.run(["git", "clone", "--depth", "1", "--branch", TAG, "https://github.com/SDL-HQ/sir-firewall", str(dest)], check=True)
    head = subprocess.run(["git", "-C", str(dest), "rev-parse", "HEAD"], capture_output=True, text=True, check=True).stdout.strip()
    if head != COMMIT:
        print(f"HEAD is {head}, pinned {COMMIT}", file=sys.stderr)
        return 1
    dirty = subprocess.run(["git", "-C", str(dest), "status", "--porcelain", "--", str(PACKAGE), "policy"], capture_output=True, text=True, check=True).stdout.strip()
    if dirty:
        print(f"the clone's gate differs from the pinned commit:\n{dirty}", file=sys.stderr)
        return 1
    print(f"sir-firewall at {TAG} ({COMMIT})")
    print(f"package source digest {source_digest(dest / PACKAGE)}")
    print(f"install it with: python3 -m pip install --no-deps -e {dest}")
    print(dest)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
