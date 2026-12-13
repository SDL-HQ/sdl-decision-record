"""Does a Cedar conformance record detect a different engine? Measured per installed cedarpy.

    export CEDAR_DRT_ROOT=/path/outside/repo/cedar-drt           # from tools/fetch_cedar_drt.py
    <venv-with-some-cedarpy>/bin/python tools/cedar_engine_drift.py run --out drift-<ver>.json
    python3 tools/cedar_engine_drift.py merge drift-*.json         # → examples/cedar/drt-results-by-engine.json
                                                                   #   and examples/cedar/conformance/<engine>.json, one per engine
    python3 tools/cedar_engine_drift.py digest examples/cedar/conformance/cedarpy-4.8.7.json   # the evidence digest a record names

An engine whose run agrees in full can be named in a record as established
(`decider.established_versions`, SPEC §8) with the digest of its run's result;
`merge` writes that result per engine under `examples/cedar/conformance/` and
`digest` prints the digest the record names and the verifier checks
(`dr.verify --conformance-evidence`).

`run` does three things with whatever cedarpy is installed:

1. The full generated corpus (45,416 requests at the pin) through the
   conformance decider, compared with the corpus's expected decisions, both
   directions counted (tools/cedar_conformance.py).
2. The verifier's own verdict on the signed sample record
   `examples/cedar/out/conformance-drt-sample` with `--replay`: the record
   names the engine version it was made under, and the verifier does not
   replay under a different one (replay `unknown`, verdict NOT ESTABLISHED).
3. The recomputation the verifier declined, forced: every retained input of
   the sample record re-decided with the installed engine and compared with
   the row. This is what an engine that misreported its version, or a record
   that did not name one, would be judged by. It is a measurement of what the
   version check stands in for, not a verifier mode; the verifier has no
   switch for it.

The record's own version check is one-directional by design: an engine that
agrees on every row of the corpus is refused exactly as one that does not.
`run` reports both, so that cost is a figure and not a remark.
"""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from dr import cli  # noqa: E402
from dr.child import raised_as  # noqa: E402

SAMPLE = ROOT / "examples" / "cedar" / "out" / "conformance-drt-sample"
REGISTRY = ROOT / "examples" / "keys" / "registry.json"
MERGED = ROOT / "examples" / "cedar" / "drt-results-by-engine.json"
EVIDENCE_DIR = ROOT / "examples" / "cedar" / "conformance"

#: An engine name reaches this tool inside a results file a caller named, and
#: becomes the last component of a path under `EVIDENCE_DIR`, which this tool
#: reads, compares and writes. Measured on 28 November 2026: a results file
#: whose `engine` was an absolute path had `merge` write the file's own
#: `full_corpus` at that path and replace what was there, at exit 0, because
#: joining an absolute path to a directory gives the absolute path. So the name
#: is checked where the results file is loaded, before anything is opened or
#: written.
#:
#: The prefixes are the ones this tool's own `run` writes, which is the
#: conformance decider's `DECIDER_VERSION` up to its last `-`. They are stated
#: here rather than asked of those modules, because `merge` runs under a plain
#: `python3` with neither cedarpy nor Lean installed, where asking returns `cedarpy-unavailable` and says
#: nothing about the prefix a real run writes.
#: `tests/test_an_engine_name_is_one_path_component.py` holds the two together,
#: which makes this a cross-check and not a second copy of one value.
ENGINE_PREFIXES = ("cedarpy-", "cedar-lean-")
#: What may follow a prefix: one path component, so no separator, nothing that
#: climbs, and nothing empty. A version string or `unavailable`.
ENGINE_TAIL = re.compile(r"[A-Za-z0-9][A-Za-z0-9.]*\Z")
#: `cmd_merge` already returned 1 for a committed file it refuses to overwrite:
#: this tool did not do what was asked. A name it refuses is the same answer.
REFUSED = 1


def engine_name(value, where: str) -> str:
    """`value` as one path component of a form `run` writes, or a refusal."""
    if not isinstance(value, str):
        cli.refuse(f'{where}: "engine" is {type(value).__name__} and not a name',
                   REFUSED)
    prefix = next((p for p in ENGINE_PREFIXES if value.startswith(p)), None)
    if prefix is None or not ENGINE_TAIL.match(value[len(prefix):]):
        cli.refuse(
            f'{where}: "engine" is {value!r}, which is not a name this tool\'s '
            f'own run writes ({" or ".join(p + "<version>" for p in ENGINE_PREFIXES)}). '
            f'It would be the last component of a path under '
            f'{EVIDENCE_DIR.relative_to(ROOT)}, so nothing was opened or written.',
            REFUSED)
    return value



def verifier_verdict(python: str) -> dict:
    p = subprocess.run([python, "-m", "dr.verify", str(SAMPLE), "--registry", str(REGISTRY), "--replay", "emitters.cedar_conformance", "--json"],
                       cwd=ROOT, capture_output=True, text=True)
    try:
        rep = json.loads(p.stdout)
    except json.JSONDecodeError:
        return {"exit": p.returncode, "error": (p.stdout + p.stderr)[-400:]}
    props = {x["property"]: x for x in rep["properties"]} if "properties" in rep else rep
    replay = props.get("replay", {})
    return {"exit": p.returncode, "verdict": rep.get("verdict"), "replay_state": replay.get("state"), "replay_detail": replay.get("detail")}


def forced_replay() -> dict:
    """Re-decide the sample record's retained inputs with the installed engine, ignoring the version the record names."""
    from dr.emit import LEDGER_FILE  # noqa: E402
    from dr.record import POLICY_FILE  # noqa: E402
    from dr.verify import _read_inputs  # noqa: E402
    from dr.canonical import read_jsonl  # noqa: E402
    from emitters import cedar_conformance as CC  # noqa: E402

    record = json.loads((SAMPLE / "record.json").read_text())
    rows = [json.loads(line) for _, line in read_jsonl(SAMPLE / LEDGER_FILE, root=SAMPLE)]
    policy = json.loads((SAMPLE / POLICY_FILE).read_text())
    inputs = [item["input"] for item in _read_inputs(SAMPLE, rows)[0]]
    d = CC.Decider(policy)
    first = None
    differ = 0
    raised = 0
    flips = {"ALLOW->DENY": 0, "DENY->ALLOW": 0, "reason-only": 0}
    for row, item in zip(rows, inputs):
        try:
            outcome, reason, _ = d.decide(item)
        except Exception as e:  # noqa: BLE001  (an engine that raises on a retained input would fail the replay; counted, not decided)
            raised += 1
            differ += 1
            if first is None:
                first = {"seq": row["seq"], "row": [row["outcome"], row["reason"]], "replay": ["raised", f"{raised_as(e)}: {str(e)[:60]}"]}
            continue
        if (outcome, reason) != (row["outcome"], row["reason"]):
            differ += 1
            if outcome != row["outcome"]:
                flips[f"{row['outcome']}->{outcome}"] += 1
            else:
                flips["reason-only"] += 1
            if first is None:
                first = {"seq": row["seq"], "row": [row["outcome"], row["reason"]], "replay": [outcome, reason]}
    out = {"record_names": f"{record['decider']['id']}@{record['decider']['version']}", "installed": f"{CC.DECIDER_ID}@{CC.DECIDER_VERSION}",
           "rows": len(rows), "rows_differ": differ, "flips": flips, "first_difference": first,
           "would_fail_replay": differ > 0}
    if raised:
        out["raised"] = raised
    return out


def cmd_run(out: Path) -> int:
    from tools.cedar_conformance import corpus_tests, run_corpus  # noqa: E402

    root = Path(os.environ["CEDAR_DRT_ROOT"])
    t0 = time.time()
    corpus = run_corpus(root, corpus_tests(root))
    corpus.pop("disagreements_sample", None)
    result = {"engine": corpus["engine"], "full_corpus": corpus, "verifier_on_sample_record": verifier_verdict(sys.executable), "forced_recomputation_on_sample_record": forced_replay(),
              "seconds": round(time.time() - t0), "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    out.write_text(json.dumps(result, indent=1) + "\n")
    print(json.dumps({k: v for k, v in result.items() if k != "full_corpus"}, indent=1))
    fc = corpus
    print(f"full corpus: {fc['agree_decision_reason_and_error_presence']} of {fc['requests']} agree; allow where corpus expects deny {fc['allow_where_corpus_expects_deny']}; "
          f"deny where corpus expects allow {fc['deny_where_corpus_expects_allow']}; disagreements without an engine error {fc['of_which_without_engine_error']}")
    return 0


TIMING_KEYS = ("seconds", "generated_utc")
LIST_KEYS = ("disagreements_sample", "disagreements_without_engine_error", "disagreements_without_engine_error_sample")


def same_measurement(a: dict, b: dict) -> bool:
    """Two corpus results of one engine are the same measurement when every figure agrees; the timing fields are not figures, and
    the lists of cases are compared through their counts (an older file holds a sample of the silent cases, a newer one all of them)."""
    strip = lambda d: {k: v for k, v in d.items() if k not in TIMING_KEYS and k not in LIST_KEYS}  # noqa: E731
    return strip(a) == strip(b)


def silent_cases(fc: dict) -> tuple[list, bool]:
    """The silent disagreements an evidence file holds, and whether that is all of them."""
    full = fc.get("disagreements_without_engine_error")
    if full is not None:
        return full, True
    sample = fc.get("disagreements_without_engine_error_sample") or []
    return sample, len(sample) == fc.get("of_which_without_engine_error", 0)


def cmd_merge(files) -> int:
    runs = [json.loads(Path(f).read_text()) for f in files]
    # Before the sort, which reads the name, and before anything is opened
    # or written.
    for f, r in zip(files, runs):
        engine_name(r.get("engine"), str(f))
    runs.sort(key=lambda r: [int(x) if x.isdigit() else x for x in r["engine"].replace("cedarpy-", "").split(".")])
    record = json.loads((SAMPLE / "record.json").read_text())
    EVIDENCE_DIR.mkdir(exist_ok=True)
    reran = []
    for r in runs:
        # An evidence file under conformance/ may be named by a signed record through its digest, which covers the timing
        # fields. It is never overwritten. A re-run that reports the same figures leaves it in place and takes its content,
        # so the merged file and the evidence file agree byte for byte; a re-run that reports different figures is refused
        # here, because that is a difference in the measurement and not in its timing, and it is for a person to look at.
        ev = EVIDENCE_DIR / f"{r['engine']}.json"
        if ev.exists():
            committed = json.loads(ev.read_text())
            if not same_measurement(committed, r["full_corpus"]):
                print(f"refused: {ev} is committed with different figures from this run of {r['engine']}; "
                      f"a record may name its digest, so it is not overwritten. Compare the two and decide.", file=sys.stderr)
                return 1
            reran.append({"engine": r["engine"], "committed_generated_utc": committed.get("generated_utc"), "rerun_generated_utc": r["full_corpus"].get("generated_utc"), "same_figures": True})
            r["full_corpus"] = committed
        else:
            ev.write_text(json.dumps(r["full_corpus"], indent=1, sort_keys=True) + "\n")
    table = []
    for r in runs:
        fc, v, f = r["full_corpus"], r["verifier_on_sample_record"], r["forced_recomputation_on_sample_record"]
        table.append({"engine": r["engine"], "corpus_agree": fc["agree_decision_reason_and_error_presence"], "corpus_requests": fc["requests"],
                      "raised": fc.get("raised", 0),
                      "allow_where_corpus_expects_deny": fc["allow_where_corpus_expects_deny"], "deny_where_corpus_expects_allow": fc["deny_where_corpus_expects_allow"],
                      "disagreements_without_engine_error": fc["of_which_without_engine_error"],
                      "verifier_replay": v.get("replay_state"), "verifier_verdict": v.get("verdict"), "verifier_exit": v.get("exit"),
                      "forced_rows_differ": f["rows_differ"], "forced_rows": f["rows"], "forced_flips": f["flips"], "forced_raised": f.get("raised", 0)})
    slim = [{**r, "full_corpus": {k: v2 for k, v2 in r["full_corpus"].items() if k != "disagreements_without_engine_error"}} for r in runs]
    merged = {"record": str(SAMPLE.relative_to(ROOT)), "record_names": f"{record['decider']['id']}@{record['decider']['version']}",
              "corpus_pin": runs[0]["full_corpus"]["pin"], "engines": table, "runs": slim, "reran_with_same_figures": reran,
              "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    MERGED.write_text(json.dumps(merged, indent=1) + "\n")
    print(json.dumps(table, indent=1))
    return 0


def cmd_digest(path: Path) -> int:
    from dr.canonical import digest_obj, read_argument  # noqa: E402

    body = json.loads(read_argument(path).decode("utf-8"))
    print(digest_obj(body.get("full_corpus", body)))
    return 0


def cmd_matrix(out: Path) -> int:
    """Per release: what cedarpy answers against Cedar's own corpus, the silent cases listed in full, and the signed record re-decided."""
    merged = json.loads(MERGED.read_text())
    key = lambda e: [int(x) if x.isdigit() else x for x in e["engine"].replace("cedarpy-", "").split(".")]  # noqa: E731
    engines = sorted(merged["engines"], key=key)
    L = ["# Engine drift: cedarpy across its releases, against Cedar's own corpus", "",
         f"Generated by `tools/cedar_engine_drift.py matrix` from `examples/cedar/drt-results-by-engine.json` and the per-engine files "
         f"under `examples/cedar/conformance/`, which hold every silent disagreement in full. Corpus: cedar-integration-tests at "
         f"`{merged['corpus_pin']}`; the signed record is `{merged['record']}`, which names `{merged['record_names']}`. "
         f"{len(engines)} releases. Every number is read from a run; none is written by hand.", "",
         "A **silent** disagreement is a request the engine answered with no evaluation error and an outcome or reason other "
         "than the corpus's. A disagreement **with an error** is one where the engine reported an evaluation error, which Cedar "
         "turns into DENY with a diagnostic; across releases these are overwhelmingly syntax, schema or extension features the "
         "older engine does not have, and they are counted here and not called drift. A request the engine **raised** on "
         "(a Python exception from `is_authorized` instead of a response) has no outcome, no reason and no diagnostic; it is "
         "counted in its own column and in none of the others.", "",
         "| release | requests | agree | disagree, with an error | silent | raised | allow where deny expected | deny where allow expected | record rows re-decided differently | of which ALLOW→DENY | DENY→ALLOW | reason only | or raised | verifier replay |",
         "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|"]
    for e in engines:
        f = e.get("forced_flips") or {}
        raised = e.get("raised", 0)
        disagree = e["corpus_requests"] - e["corpus_agree"] - raised
        L.append(f"| {e['engine'].replace('cedarpy-', '')} | {e['corpus_requests']} | {e['corpus_agree']} | {disagree - e['disagreements_without_engine_error']} | "
                 f"{e['disagreements_without_engine_error']} | {raised} | {e['allow_where_corpus_expects_deny']} | {e['deny_where_corpus_expects_allow']} | "
                 f"{e['forced_rows_differ']} of {e['forced_rows']} | {f.get('ALLOW->DENY', 0)} | {f.get('DENY->ALLOW', 0)} | {f.get('reason-only', 0)} | "
                 f"{e.get('forced_raised', 0)} | {e['verifier_replay']} |")
    raisers = [e for e in engines if e.get("raised")]
    if raisers:
        L += ["", "## What the engines that raised, raised", "", "| release | raised | kinds (exception and the start of its message, with counts) |", "|---|---:|---|"]
        for e in raisers:
            fc = json.loads((EVIDENCE_DIR / f"{e['engine']}.json").read_text())
            kinds = "; ".join(f"`{k}` {n}" for k, n in fc.get("raised_kinds", []))
            L.append(f"| {e['engine'].replace('cedarpy-', '')} | {e['raised']} | {kinds} |")
    L += ["", "## The silent cases, in full", "",
          "Releases whose silent cases are the same list are shown once, together.", ""]
    groups: list[tuple[list, list, bool, int]] = []  # (releases, cases, complete, count)
    for e in engines:
        # The same check, at the other place a name becomes a path component.
        # The merged file is this repository's and `merge` checked the names on
        # the way in, so this is the guard holding wherever the name is used
        # rather than a second guard.
        ev = EVIDENCE_DIR / f"{engine_name(e.get('engine'), str(MERGED.relative_to(ROOT)))}.json"
        if not ev.exists():
            continue
        fc = json.loads(ev.read_text())
        silent, complete = silent_cases(fc)
        if not silent:
            continue
        key = [(x["test"], x["request"], x["got"], x["want"]) for x in silent]
        for g in groups:
            if g[1] == key and g[2] == complete and g[3] == fc.get("of_which_without_engine_error"):
                g[0].append(e["engine"])
                break
        else:
            groups.append(([e["engine"]], key, complete, fc.get("of_which_without_engine_error")))
    for releases, key, complete, count in groups:
        names = ", ".join(r.replace("cedarpy-", "") for r in releases)
        head = f"### {names}: {len(key)}" if complete else f"### {names}: {count}, of which the evidence file holds a sample of {len(key)}"
        L += [head, "", "| test | request | got | corpus expects |", "|---|---:|---|---|"]
        for test, request, got, want in key:
            L.append(f"| {test} | {request} | {got[0]} ({got[1]}) | {want[0]} ({want[1]}) |")
        L.append("")
    if not groups:
        L += ["None in any release measured.", ""]
    reran = merged.get("reran_with_same_figures") or []
    if reran:
        L += ["## Evidence files a record may name", "",
              "An evidence file under `examples/cedar/conformance/` can be named by a signed record through its digest, which "
              "covers the file's timing fields, so `merge` never rewrites one. These releases were run again for this page and "
              "reported the same figures as their committed file, which stays as it is:", "",
              "| release | committed run | run again |", "|---|---|---|"]
        for r in reran:
            L.append(f"| {r['engine'].replace('cedarpy-', '')} | {r['committed_generated_utc']} | {r['rerun_generated_utc']} |")
        L.append("")
    L += ["## What this does not establish", "",
          "- What changed in the engine between two adjacent releases whose figures differ: the matrix names the release, "
          "not the cause.",
          "- Anything about a policy set with more than one policy: every test in this corpus holds exactly one policy, so "
          "no agreement here speaks to a forbid overriding a permit.",
          "- Anything about correctness: the corpus's expectation is the current behaviour."]
    if raisers:
        L.append("- What an engine that raised would have decided: a raised request is counted and nothing is said about its outcome.")
    L.append("")
    out.write_text("\n".join(L))
    print(f"wrote {out}: {len(engines)} releases")
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["run"]:
        out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else ROOT / "examples" / "cedar" / "drt-engine-drift.json"
        return cmd_run(out)
    if argv[:1] == ["merge"]:
        return cmd_merge(argv[1:])
    if argv[:1] == ["matrix"]:
        return cmd_matrix(Path(argv[argv.index("--out") + 1]) if "--out" in argv else ROOT / "examples" / "cedar" / "DRIFT.md")
    if argv[:1] == ["digest"] and len(argv) == 2:
        return cmd_digest(Path(argv[1]))
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
