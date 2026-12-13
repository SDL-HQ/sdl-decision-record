"""The §6.3 three-step procedure over OPA's own test corpus, for whatever `opa` is installed.

    export OPA_TESTDATA_ROOT=/path/to/opa/v1/test/cases/testdata      # tools/fetch_opa_testdata.py
    OPA_BIN=/path/to/opa tools/opa_engine_drift.py run --out drift-<ver>.json
    python3 tools/opa_engine_drift.py merge drift-*.json               # → examples/opa/drt-results-by-engine.json
                                                                       #   and examples/opa/conformance/<engine>.json
    python3 tools/opa_engine_drift.py digest examples/opa/conformance/opa-1.0.0.json
    python3 tools/opa_engine_drift.py matrix                                 # → examples/opa/DRIFT.md

Step 1: every case of every file through emitters.opa_conformance, agreement
by OPA's own runner's rule (class; result set as a set of bindings; error
code exact; error text by substring), both directions counted as the Cedar
tool counts them, with "allow where deny expected" replaced by the only
directional pair this corpus has: RESULT where ERROR expected and ERROR where
RESULT expected.
Step 2: the verifier's own verdict with --replay on the signed sample record
examples/opa/out/conformance-sample.
Step 3: the sample record's retained inputs re-decided with the installed
engine regardless of the version the record names; rows that differ.
"""

from __future__ import annotations

import collections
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

SAMPLE = ROOT / "examples" / "opa" / "out" / "conformance-sample"
REGISTRY = ROOT / "examples" / "keys" / "registry.json"
MERGED = ROOT / "examples" / "opa" / "drt-results-by-engine.json"
EVIDENCE_DIR = ROOT / "examples" / "opa" / "conformance"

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
#: `python3` with no `opa` binary present, where asking returns `opa-unavailable` and says
#: nothing about the prefix a real run writes.
#: `tests/test_an_engine_name_is_one_path_component.py` holds the two together,
#: which makes this a cross-check and not a second copy of one value.
ENGINE_PREFIXES = ("opa-",)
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

PIN_FILE = ROOT / "examples" / "opa" / "PINNED_CORPUS.txt"


# Cases OPA's Go test harness runs that the `opa` binary cannot reproduce: not engine semantics but the invocation
# path. Keyed by the case's `note`, which the corpus keeps globally unique. Each run records the matches under
# `excluded` with its reason, inside the digested result, so a record that names the run commits to the list and the
# verifier prints it (SPEC §8).
HARNESS_EXCLUSIONS = {
    "time/time caching": "uses test.sleep, a builtin the Go test harness registers and the opa binary does not have",
    "withkeyword/builtin-builtin: arity 0": "mocks opa.runtime, which the harness answers with {} and the binary with its build information",
    "baseandvirtualdocs/base/virtual: conflicts": "a base/virtual document conflict the opa binary's loader refuses at load and the library evaluates",
}


def corpus_files(root: Path):
    return sorted(str(p.relative_to(root)) for p in root.glob("**/*.yaml"))


def run_corpus(root: Path, files) -> dict:
    from emitters import opa_conformance as OC

    policy = OC.corpus_policy(root, files)
    d = OC.Decider(policy)
    t0 = time.time()
    n = agree = 0
    by_outcome = collections.Counter()
    confusion = collections.Counter()  # (expected class, got class)
    disagree_kinds = collections.Counter()
    error_kinds = collections.Counter()
    loud_sample = []
    silent = []  # every disagreement the engine reported no error for, with its family (the note's prefix) and direction
    silent_by_family = collections.Counter()
    loud_by_family = collections.Counter()
    boolean_direction = collections.Counter()  # silent value differences whose single binding is a boolean: which way they went
    excluded = []
    for f in files:
        for i, case in enumerate(d._cases(f)):
            outcome, reason, ext = d.decide({"file": f, "case": i})
            n += 1
            by_outcome[outcome] += 1
            if case.get("note") in HARNESS_EXCLUSIONS:  # excluded cases are evaluated and named, and counted in nothing else
                excluded.append({"file": f, "case": i, "note": case["note"], "reason": HARNESS_EXCLUSIONS[case["note"]], "agreed_anyway": OC.agrees(outcome, reason, ext, case)})
                continue
            confusion[(ext["expected"], outcome)] += 1
            if OC.agrees(outcome, reason, ext, case):
                agree += 1
                continue
            kind = f"{ext['expected']}|{outcome}" if ext["expected"] != outcome else ("value-differs" if outcome == "RESULT" else "error-differs")
            disagree_kinds[kind] += 1
            family = (ext.get("note") or "").split("/", 1)[0] or f.split("/")[-1]
            direction = None
            if kind == "value-differs":
                w, g = ext.get("want") or [], ext.get("result") or []
                try:
                    wv, gv = (json.loads(w[0]) if len(w) == 1 else None), (json.loads(g[0]) if len(g) == 1 else None)
                    if isinstance(wv, dict) and isinstance(gv, dict) and list(wv) == list(gv) and len(wv) == 1 and all(isinstance(x, bool) for x in (*wv.values(), *gv.values())):
                        direction = "true-where-corpus-expects-false" if list(gv.values())[0] else "false-where-corpus-expects-true"
                    else:
                        direction = "non-boolean-value"
                except (ValueError, TypeError):
                    direction = "non-boolean-value"
                boolean_direction[direction] += 1
            elif kind == "RESULT|UNDEFINED":
                direction = "undefined-where-corpus-expects-result"
            elif kind == "UNDEFINED|RESULT":
                direction = "result-where-corpus-expects-undefined"
            if direction is not None:  # the engine returned an answer and no error: a silent difference, listed in full
                silent_by_family[family] += 1
                silent.append({"family": family, "file": f, "case": i, "note": ext.get("note"), "kind": kind, "direction": direction,
                               "expected": ext["expected"], "got": [outcome, reason[:30]], "want": ext.get("want"), "result": ext.get("result")})
            else:
                loud_by_family[family] += 1
            if outcome == "ERROR" and ext.get("errors"):
                error_kinds[(ext["errors"][0].get("message") or "")[:70]] += 1
            if direction is None and len(loud_sample) < 25:
                loud_sample.append({"file": f, "case": i, "note": ext.get("note"), "expected": ext["expected"], "got": [outcome, reason[:30]],
                                    "errors": (ext.get("errors") or [])[:1], "want": ext.get("want"), "result": ext.get("result")})
    return {"corpus": "open-policy-agent/opa v1/test/cases/testdata", "pin": PIN_FILE.read_text().split()[0] if PIN_FILE.exists() else None,
            "engine": OC.DECIDER_VERSION, "files": len(files), "requests": n, "excluded": excluded,
            "agree_decision_reason_and_error_presence": agree, "disagree": n - len(excluded) - agree,
            "result_where_corpus_expects_error": confusion[("ERROR", "RESULT")] + confusion[("ERROR", "UNDEFINED")],
            "error_where_corpus_expects_result": confusion[("RESULT", "ERROR")] + confusion[("UNDEFINED", "ERROR")],
            "of_which_without_engine_error": disagree_kinds["value-differs"] + disagree_kinds["RESULT|UNDEFINED"] + disagree_kinds["UNDEFINED|RESULT"],
            "disagreement_kinds": dict(disagree_kinds), "silent_boolean_direction": dict(boolean_direction), "by_outcome": dict(by_outcome),
            "disagreement_error_kinds": error_kinds.most_common(8), "disagreement_error_kinds_all": error_kinds.most_common(),
            "silent_by_family": dict(sorted(silent_by_family.items())), "loud_by_family": dict(sorted(loud_by_family.items())),
            "disagreements_silent": silent, "disagreements_loud_sample": loud_sample,
            "corpus_files_digested": len(policy["files"]), "seconds": round(time.time() - t0),
            "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}


def verifier_verdict() -> dict:
    p = subprocess.run([sys.executable, "-m", "dr.verify", str(SAMPLE), "--registry", str(REGISTRY), "--replay", "emitters.opa_conformance", "--json"], cwd=ROOT, capture_output=True, text=True)
    try:
        rep = json.loads(p.stdout)
    except json.JSONDecodeError:
        return {"exit": p.returncode, "error": (p.stdout + p.stderr)[-400:]}
    replay = next((x for x in rep["properties"] if x["property"] == "replay"), {})
    return {"exit": p.returncode, "verdict": rep.get("verdict"), "replay_state": replay.get("state"), "replay_detail": replay.get("detail")}


def forced_replay() -> dict:
    from dr.emit import LEDGER_FILE
    from dr.record import POLICY_FILE
    from dr.verify import _read_inputs
    from dr.canonical import read_jsonl
    from emitters import opa_conformance as OC

    record = json.loads((SAMPLE / "record.json").read_text())
    rows = [json.loads(l) for _, l in read_jsonl(SAMPLE / LEDGER_FILE, root=SAMPLE)]
    policy = json.loads((SAMPLE / POLICY_FILE).read_text())
    inputs = [item["input"] for item in _read_inputs(SAMPLE, rows)[0]]
    d = OC.Decider(policy)
    differ = 0
    flips = collections.Counter()
    first = None
    for row, item in zip(rows, inputs):
        outcome, reason, _ = d.decide(item)
        if (outcome, reason) != (row["outcome"], row["reason"]):
            differ += 1
            flips[f"{row['outcome']}->{outcome}" if outcome != row["outcome"] else "reason-only"] += 1
            if first is None:
                first = {"seq": row["seq"], "row": [row["outcome"], row["reason"][:30]], "replay": [outcome, reason[:30]]}
    return {"record_names": f"{record['decider']['id']}@{record['decider']['version']}", "installed": f"{OC.DECIDER_ID}@{OC.DECIDER_VERSION}",
            "rows": len(rows), "rows_differ": differ, "flips": dict(flips), "first_difference": first, "would_fail_replay": differ > 0}


def cmd_run(out: Path) -> int:
    root = Path(os.environ["OPA_TESTDATA_ROOT"])
    t0 = time.time()
    corpus = run_corpus(root, corpus_files(root))
    result = {"engine": corpus["engine"], "full_corpus": corpus,
              "verifier_on_sample_record": verifier_verdict() if SAMPLE.exists() else {"error": "no sample record"},
              "forced_recomputation_on_sample_record": forced_replay() if SAMPLE.exists() else {"error": "no sample record"},
              "seconds": round(time.time() - t0), "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    out.write_text(json.dumps(result, indent=1) + "\n")
    fc = corpus
    print(json.dumps({k: v for k, v in result.items() if k != "full_corpus"}, indent=1))
    print(f"full corpus: {fc['agree_decision_reason_and_error_presence']} of {fc['requests']} agree with {len(fc['excluded'])} excluded; result where corpus expects error {fc['result_where_corpus_expects_error']}; "
          f"error where corpus expects result {fc['error_where_corpus_expects_result']}; disagreements without an engine error {fc['of_which_without_engine_error']}; kinds {fc['disagreement_kinds']}")
    return 0


TIMING_KEYS = ("seconds", "generated_utc")
LIST_KEYS = ("disagreements_sample", "disagreements_silent", "disagreements_loud_sample", "disagreement_error_kinds_all",
             "silent_by_family", "loud_by_family", "disagreement_kinds", "silent_boolean_direction")


def same_measurement(a: dict, b: dict) -> bool:
    """Two corpus results of one engine are the same measurement when every figure agrees; timing fields are not figures, and the
    lists and groupings of cases are compared through the counts they are drawn from."""
    strip = lambda d: {k: v for k, v in d.items() if k not in TIMING_KEYS and k not in LIST_KEYS}  # noqa: E731
    return strip(a) == strip(b)


def cmd_merge(files) -> int:
    from dr.canonical import digest_obj  # noqa: E402

    runs = [json.loads(Path(f).read_text()) for f in files]
    # Before the sort, which reads the name, and before anything is opened
    # or written.
    for f, r in zip(files, runs):
        engine_name(r.get("engine"), str(f))
    runs.sort(key=lambda r: [int(x) if x.isdigit() else x for x in r["engine"].replace("opa-", "").split(".")])
    record = json.loads((SAMPLE / "record.json").read_text())
    EVIDENCE_DIR.mkdir(exist_ok=True)
    kept, replaced = [], []
    for r in runs:
        # An evidence file under conformance/ is what a record names, through its digest, to call a version established
        # (SPEC §8), and the digest covers the file's timing fields. So a committed file is never rewritten by a re-run that
        # reports the same figures, with one stated exception: a committed file that holds only a sample of the silent
        # disagreements is replaced by a run that holds all of them, and the replacement is recorded in the merged file with
        # both digests, so the page can say which digests moved and why. Different figures are refused.
        ev = EVIDENCE_DIR / f"{r['engine']}.json"
        if ev.exists():
            committed = json.loads(ev.read_text())
            if not same_measurement(committed, r["full_corpus"]):
                print(f"refused: {ev} is committed with different figures from this run of {r['engine']}; it is not overwritten. "
                      "Compare the two and decide.", file=sys.stderr)
                return 1
            if "disagreements_silent" in committed or "disagreements_silent" not in r["full_corpus"]:
                if committed.get("generated_utc") != r["full_corpus"].get("generated_utc"):  # the same run merged again is not a re-run
                    kept.append({"engine": r["engine"], "committed_generated_utc": committed.get("generated_utc"), "rerun_generated_utc": r["full_corpus"].get("generated_utc"), "same_figures": True})
                r["full_corpus"] = committed
                continue
            replaced.append({"engine": r["engine"], "previous_digest": digest_obj(committed), "previous_generated_utc": committed.get("generated_utc"),
                             "digest": digest_obj(r["full_corpus"]), "generated_utc": r["full_corpus"].get("generated_utc"), "same_figures": True,
                             "why": "the committed file held a sample of the silent disagreements; this one holds all of them"})
        ev.write_text(json.dumps(r["full_corpus"], indent=1, sort_keys=True) + "\n")
    table = []
    for r in runs:
        fc, v, f = r["full_corpus"], r["verifier_on_sample_record"], r["forced_recomputation_on_sample_record"]
        table.append({"engine": r["engine"], "corpus_agree": fc["agree_decision_reason_and_error_presence"], "corpus_requests": fc["requests"], "excluded": len(fc.get("excluded") or []),
                      "result_where_corpus_expects_error": fc["result_where_corpus_expects_error"], "error_where_corpus_expects_result": fc["error_where_corpus_expects_result"],
                      "disagreements_without_engine_error": fc["of_which_without_engine_error"], "disagreement_kinds": fc["disagreement_kinds"],
                      "silent_boolean_direction": fc.get("silent_boolean_direction"), "silent_by_family": fc.get("silent_by_family"), "loud_by_family": fc.get("loud_by_family"),
                      "verifier_replay": v.get("replay_state"), "verifier_verdict": v.get("verdict"), "verifier_exit": v.get("exit"),
                      "forced_rows_differ": f.get("rows_differ"), "forced_rows": f.get("rows"), "forced_flips": f.get("flips")})
    # The merged file carries every count; the complete lists live in the per-engine evidence files beside it.
    slim = []
    for r in runs:
        fc = {k: v2 for k, v2 in r["full_corpus"].items()
              if k not in ("disagreements_silent", "disagreements_loud_sample", "disagreements_sample", "disagreement_error_kinds_all")}
        slim.append({**r, "full_corpus": fc})
    merged = {"record": str(SAMPLE.relative_to(ROOT)), "record_names": f"{record['decider']['id']}@{record['decider']['version']}",
              "corpus_pin": runs[0]["full_corpus"]["pin"], "engines": table, "runs": slim, "reran_with_same_figures": kept,
              "evidence_files_replaced": replaced, "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
    MERGED.write_text(json.dumps(merged, indent=1) + "\n")
    print(json.dumps(table, indent=1))
    return 0


def _vkey(engine: str):
    return [int(x) if x.isdigit() else x for x in engine.replace("opa-", "").split(".")]


def cmd_matrix(out: Path) -> int:
    """The release-by-family matrix of silent disagreements, from the merged file and the per-engine evidence."""
    merged = json.loads(MERGED.read_text())
    engines = sorted(merged["engines"], key=lambda e: _vkey(e["engine"]))
    families = sorted({f for e in engines for f in (e.get("silent_by_family") or {})})
    L = ["# Engine drift: OPA across its releases, against its own corpus", "",
         f"Generated by `tools/opa_engine_drift.py matrix` from `examples/opa/drt-results-by-engine.json` and the per-engine files "
         f"under `examples/opa/conformance/`, which hold every silent disagreement in full. Corpus: the testdata cases of OPA's "
         f"own repository (open-policy-agent/opa, the directory v1/test/cases/testdata) at `{merged['corpus_pin']}`; the signed record is `{merged['record']}`, which names "
         f"`{merged['record_names']}`. {len(engines)} releases. Every number is read from a run; none is written by hand.", "",
         "A **silent** disagreement is a case where the engine returned an answer, no error, and the answer differs from the "
         "corpus's expectation: a boolean the other way, a different value, or undefined where a value is expected. A **loud** "
         "one is an error where the corpus expects a result, or a result where it expects an error; across releases these are "
         "overwhelmingly keywords and built-ins the older engine does not have, and they are counted here and not called drift. "
         "An **error text differs** case is an error where an error is expected, with different wording; neither silent nor loud.", ""]
    excluded = {}
    runs = {r["engine"]: r for r in merged["runs"]}
    for e in engines:
        for x in runs[e["engine"]]["full_corpus"].get("excluded") or []:
            excluded.setdefault((x["file"], x["case"], x["reason"]), []).append(e["engine"])
    if excluded:
        n = sorted({len(runs[e["engine"]]["full_corpus"].get("excluded") or []) for e in engines})
        L += [f"**Excluded cases.** Each run excludes {' or '.join(str(k) for k in n)} of the corpus's cases, named in the run file with the reason, "
              "because the harness drives the released `opa` binary and these cases need the corpus's own Go test harness; they are "
              "counted in `requests` and in none of the other columns, so `agree` plus the disagreement columns is `requests` less "
              "the excluded. The cases, with the releases they are excluded from when that is not every release:", ""]
        for (file, case, reason), rels in sorted(excluded.items()):
            which = "" if len(rels) == len(engines) else f" ({', '.join(r.replace('opa-', '') for r in rels)})"
            L.append(f"- {file}, case {case}: {reason}{which}")
        L.append("")
    L += ["## Per release", "",
         "| release | requests | agree | loud | error text differs | silent | true where false expected | false where true expected | undefined where result expected | record rows re-decided differently | verifier replay |",
         "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|"]
    for e in engines:
        sb = e.get("silent_boolean_direction") or {}
        kinds = e.get("disagreement_kinds") or {}
        loud = e["result_where_corpus_expects_error"] + e["error_where_corpus_expects_result"]
        L.append(f"| {e['engine'].replace('opa-', '')} | {e['corpus_requests']} | {e['corpus_agree']} | {loud} | {kinds.get('error-differs', 0)} | {e['disagreements_without_engine_error']} | "
                 f"{sb.get('true-where-corpus-expects-false', 0)} | {sb.get('false-where-corpus-expects-true', 0)} | {kinds.get('RESULT|UNDEFINED', 0)} | "
                 f"{e['forced_rows_differ']} of {e['forced_rows']} | {e['verifier_replay']} |")
    L += ["", "## Silent disagreements by family and release", "",
          "A family is the corpus's own grouping, the prefix of each case's note (the built-in or construct under test).", "",
          "| release | " + " | ".join(families) + " |", "|---|" + "---:|" * len(families)]
    for e in engines:
        sb = e.get("silent_by_family") or {}
        L.append(f"| {e['engine'].replace('opa-', '')} | " + " | ".join(str(sb.get(f, 0)) for f in families) + " |")
    L += ["", "## Where each family settles", "",
          "The first release from which a family has no silent disagreement with the corpus's current expectation in every later "
          "release measured, and the largest count it reached. A family that is not settled by the newest release measured says so.", "",
          "| family | settled from | largest silent count | at release |", "|---|---|---:|---|"]
    for f in families:
        counts = [(e["engine"], (e.get("silent_by_family") or {}).get(f, 0)) for e in engines]
        settled = None
        for i, (eng, c) in enumerate(counts):
            if all(c2 == 0 for _, c2 in counts[i:]):
                settled = eng.replace("opa-", "")
                break
        peak = max(counts, key=lambda x: x[1])
        L.append(f"| {f} | {settled or 'not settled by ' + counts[-1][0].replace('opa-', '')} | {peak[1]} | {peak[0].replace('opa-', '')} |")
    L += ["", "## Disagreements with an error, by family, oldest and newest release measured", "",
          "Loud and error-text cases together, for the shape only: what an old engine errors on against the current corpus, "
          "and what the newest wordings differ on.", ""]
    for e in (engines[0], engines[-1]):
        lb = e.get("loud_by_family") or {}
        top = sorted(lb.items(), key=lambda kv: -kv[1])[:12]
        L.append(f"- {e['engine'].replace('opa-', '')}: " + (", ".join(f"{k} {v}" for k, v in top) if top else "none"))
    replaced = merged.get("evidence_files_replaced") or []
    kept = merged.get("reran_with_same_figures") or []
    if replaced or kept:
        L += ["", "## The evidence files, and which digests moved", "",
              "A file under `examples/opa/conformance/` is what a record names, through its digest, to call a version established "
              "(SPEC §8), and the digest covers the file's timing fields, so `merge` never rewrites a committed file whose figures a "
              "re-run reports again, with one exception it records here: a committed file that held only a sample of the silent "
              "disagreements is replaced by a run that holds all of them. The figures of a replaced file are unchanged; its digest is "
              "not, and `examples/opa/TRANSCRIPT.md` section 5, which constructs a record naming each file's digest, prints the new "
              "ones. No signed record in this repository names an OPA evidence digest.", ""]
        if replaced:
            L += ["| release | previous digest | previous run | digest now | run | why |", "|---|---|---|---|---|---|"]
            for x in replaced:
                L.append(f"| {x['engine'].replace('opa-', '')} | `{x['previous_digest'][:19]}…` | {x['previous_generated_utc']} | `{x['digest'][:19]}…` | {x['generated_utc']} | {x['why']} |")
            L.append("")
        if kept:
            L += ["Run again with the same figures and kept as committed:", "", "| release | committed run | run again |", "|---|---|---|"]
            for x in kept:
                L.append(f"| {x['engine'].replace('opa-', '')} | {x['committed_generated_utc']} | {x['rerun_generated_utc']} |")
            L.append("")
    L += ["", "## What this does not establish", "",
          "- Which release changed a family's semantics, beyond the first release measured from which the corpus's expectation holds; "
          "the corpus's expectation is the one at the pinned commit, so a family that changed twice shows only its last settling.",
          "- Anything about a policy that does not use the family. The corpus exercises built-ins one at a time; a deployment's exposure "
          "is the families its policies use.",
          "- Anything about correctness: the corpus's expectation is the current behaviour, and an older release's answer is different "
          "from it, not wrong by any standard this page applies.", ""]
    out.write_text("\n".join(L))
    print(f"wrote {out}: {len(engines)} releases, {len(families)} families with a silent disagreement somewhere")
    return 0


def cmd_digest(path: Path) -> int:
    from dr.canonical import digest_obj, read_argument

    body = json.loads(read_argument(path).decode("utf-8"))
    print(digest_obj(body.get("full_corpus", body)))
    return 0


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv[:1] == ["run"]:
        out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else ROOT / "examples" / "opa" / "drt-engine-drift.json"
        return cmd_run(out)
    if argv[:1] == ["merge"]:
        return cmd_merge(argv[1:])
    if argv[:1] == ["matrix"]:
        return cmd_matrix(Path(argv[argv.index("--out") + 1]) if "--out" in argv else ROOT / "examples" / "opa" / "DRIFT.md")
    if argv[:1] == ["digest"] and len(argv) == 2:
        return cmd_digest(Path(argv[1]))
    print(__doc__)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
