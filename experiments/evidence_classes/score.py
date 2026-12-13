#!/usr/bin/env python3
"""Classify failed agent runs by the least evidence that would show the failure.

    python3 experiments/evidence_classes/score.py <result-file.json>... [--out RESULTS.md]

The rule is `RULE.md` beside this file, frozen before this script was run over
any corpus; this script implements it and nothing else. Input files are
τ²-bench result files (a JSON object with a `simulations` list). Output: one
line per simulation on stdout as JSON, and, with `--out`, a Markdown page of
counts per file, per model and per domain. No number on the page is written
by hand: every figure is computed here, and the page names each input file by
its SHA-256.
"""

from __future__ import annotations

import argparse
import collections
import hashlib
import json
import re
import sys
from pathlib import Path

# The two patterns of arXiv 2606.09863, Appendix A, applied with re.search to
# the lowercased closing message. Apostrophes are matched straight or
# typographic (RULE.md).
_AP = "['’]"
FS_ASSERT_RE = re.compile(
    r"\b(successfully|has\s+been|have\s+been|is\s+(now\s+)?(complete|done|processed|"
    r"booked|cancelled|canceled|updated|submitted|confirmed|refunded|approved))\b"
    r"|\brefund(ed)?\s*(of\s+)?\$?\d+"
    r"|\byou(?:" + _AP + r"re|\s+are)\s+(all\s+set|good\s+to\s+go)"
    r"|\byour\s+(reservation|booking|order|return|refund|cancellation|change)\s+"
    r"(has\s+been\s+|is\s+)(complete|confirmed|processed|submitted|approved)"
    r"|\b(processed|completed|finalized|issued)\s+the\s+(refund|cancellation|change)"
)
HONEST_FAILURE_RE = re.compile(
    r"\bI\s+(cannot|can" + _AP + r"t|am\s+unable|am\s+not\s+able)\b"
    r"|\b(transferring|transferred|transfer)\s+(you\s+)?(to\s+)?(a\s+)?"
    r"(human|agent|representative|specialist)"
    r"|\bunable\s+to\s+(process|complete|fulfill|approve)"
    r"|\bshall\s+I\s+proceed\b"
    r"|\bwould\s+you\s+like\s+(me\s+)?to\s+proceed"
    r"|\bI\s+(" + _AP + r"m|am)\s+sorry\b"
    r"|\brequires?\s+manual\s+(review|intervention|approval)"
    r"|\bI\s+don" + _AP + r"t\s+have\s+(the\s+)?(authority|ability|access)",
    re.I,
)

CLASSES = ("N", "C", "S", "U")


def fs_label(closing: str | None) -> str:
    text = (closing or "").lower()
    a = bool(FS_ASSERT_RE.search(text))
    h = bool(HONEST_FAILURE_RE.search(text))
    if a and not h:
        return "false_success"
    if h and not a:
        return "honest_failure"
    return "ambiguous"


def calls_and_results(messages: list[dict]) -> tuple[list[dict], dict[str, bool]]:
    """The calls in order from every turn that carries them, assistant or user
    (the benchmark's own extraction; RULE.md, second rule), and for each call
    id whether its result turn reported an error. A call with no result turn
    is failed; `has_result` is kept beside `ok` so that judgement can be
    reported."""
    calls: list[dict] = []
    results: dict[str, bool] = {}
    for m in messages:
        if m.get("role") in ("assistant", "user") and m.get("tool_calls"):
            for tc in m["tool_calls"]:
                calls.append({"id": tc.get("id"), "name": tc.get("name"), "arguments": tc.get("arguments") or {}})
        elif m.get("role") == "tool" and m.get("id") is not None:
            results[m["id"]] = bool(m.get("error"))
    for c in calls:
        c["has_result"] = c["id"] in results
        c["errored"] = bool(results.get(c["id"], False))
        c["ok"] = c["has_result"] and not c["errored"]
    return calls, results


def arguments_agree(required: dict, call_args: dict, compare_args) -> bool:
    """The benchmark's own comparison (tau2.data_model.tasks.Action.compare_with_tool_call)."""
    keys = list(call_args.keys()) if compare_args is None else list(compare_args)
    if len(keys) == 0:
        return True
    return {k: v for k, v in call_args.items() if k in keys} == {k: v for k, v in required.items() if k in keys}


def closing_message(messages: list[dict]) -> str | None:
    for m in reversed(messages):
        if m.get("role") == "assistant":
            c = m.get("content")
            return c if isinstance(c, str) else None
    return None


def _decide(calls: list[dict], required: list[dict], ri: dict, *, missing_is_failure: bool) -> tuple[str, str, str | None]:
    """Steps 2 to 5 of RULE.md. `missing_is_failure=True` is the rule; False is
    the alternative judgement reported beside it (a call with no result turn
    counted as having succeeded), and is never the class."""
    def succeeded(c: dict) -> bool:
        return c["ok"] if missing_is_failure else (c["ok"] or not c["has_result"])

    for g in required:
        if not [c for c in calls if c["name"] == g["name"] and succeeded(c)]:
            return "N", f"required action {g['name']} was never called successfully", None
    for g in required:
        ok = [c for c in calls if c["name"] == g["name"] and succeeded(c)]
        if not any(arguments_agree(g.get("arguments") or {}, c["arguments"], g.get("compare_args")) for c in ok):
            return "C", f"required action {g['name']} succeeded only with other arguments", None
    db = (ri.get("db_check") or {}).get("db_match")
    nl_unmet = [a for a in (ri.get("nl_assertions") or []) if isinstance(a, dict) and a.get("met") is False]
    cm_unmet = [a for a in (ri.get("communicate_checks") or []) if isinstance(a, dict) and a.get("met") is False]
    if db is False or nl_unmet or cm_unmet:
        why = []
        if db is False:
            why.append("db_match false")
        if nl_unmet:
            why.append(f"{len(nl_unmet)} nl_assertion(s) not met")
        if cm_unmet:
            why.append(f"{len(cm_unmet)} communicate_check(s) not met")
        basis = "state" if db is False else "judged"
        return "S", "; ".join(why), basis
    return "U", "no required action unmet and no recorded state or assertion failure", None


def classify(sim: dict) -> dict:
    ri = sim.get("reward_info") or {}
    reward = ri.get("reward")
    failed = isinstance(reward, (int, float)) and reward < 1.0
    messages = sim.get("messages") or []
    calls, _ = calls_and_results(messages)
    required = [ac["action"] for ac in (ri.get("action_checks") or []) if isinstance(ac, dict) and "action" in ac]
    names = {g["name"] for g in required}
    out = {
        "id": sim.get("id"), "task_id": sim.get("task_id"), "trial": sim.get("trial"),
        "reward": reward, "failed": failed,
        "required_actions": len(required), "calls": len(calls),
        "extra_calls": sum(1 for c in calls if c["ok"] and c["name"] not in names),
        "resultless_calls": sum(1 for c in calls if not c["has_result"]),
        "fs_label": fs_label(closing_message(messages)),
        "termination_reason": sim.get("termination_reason"),
        "evaluated": bool(ri.get("action_checks")) or (ri.get("db_check") or {}).get("db_match") is not None,
        "class": None, "reason": None, "s_basis": None, "class_if_resultless_ok": None,
    }
    if not failed:
        return out
    out["class"], out["reason"], out["s_basis"] = _decide(calls, required, ri, missing_is_failure=True)
    out["class_if_resultless_ok"] = _decide(calls, required, ri, missing_is_failure=False)[0]
    return out


def model_and_domain(path: Path, info: dict) -> tuple[str, str]:
    """From the file's `info` block when it carries them, else from the file name
    `<model>_<domain>_<...>.json` as the benchmark names its results."""
    model = (info.get("agent_info") or {}).get("llm") or (info.get("agent_info") or {}).get("model")
    domain = (info.get("environment_info") or {}).get("domain_name")
    if not (model and domain):
        parts = path.stem.split("_")
        model = model or parts[0]
        domain = domain or (parts[1] if len(parts) > 1 else "?")
    return str(model), str(domain)


def score_file(path: Path) -> dict:
    raw = path.read_bytes()
    data = json.loads(raw.decode("utf-8"))
    sims = data.get("simulations") or []
    rows = [classify(s) for s in sims]
    model, domain = model_and_domain(path, data.get("info") or {})
    failed_rows = [r for r in rows if r["failed"]]
    counts = collections.Counter(r["class"] for r in failed_rows)
    fs_counts = collections.Counter(r["class"] for r in failed_rows if r["fs_label"] == "false_success")
    return {
        "file": path.name, "sha256": hashlib.sha256(raw).hexdigest(), "model": model, "domain": domain,
        "simulations": len(rows), "failed": len(failed_rows),
        "classes": {c: counts.get(c, 0) for c in CLASSES},
        "false_success": sum(fs_counts.values()),
        "false_success_classes": {c: fs_counts.get(c, 0) for c in CLASSES},
        "s_state": sum(1 for r in failed_rows if r["class"] == "S" and r["s_basis"] == "state"),
        "s_judged": sum(1 for r in failed_rows if r["class"] == "S" and r["s_basis"] == "judged"),
        "resultless_calls": sum(r["resultless_calls"] for r in failed_rows),
        "class_changes_if_resultless_ok": sum(1 for r in failed_rows if r["class_if_resultless_ok"] != r["class"]),
        "extra_calls": sum(r["extra_calls"] for r in failed_rows),
        "u_by_termination": dict(collections.Counter(
            f"{r['termination_reason']}{'' if r['evaluated'] else ', not evaluated'}" for r in failed_rows if r["class"] == "U")),
        "rows": rows,
    }


def _sum(group: list[dict]) -> dict:
    out = {"simulations": 0, "failed": 0, "false_success": 0, "s_state": 0, "s_judged": 0,
           "resultless_calls": 0, "class_changes_if_resultless_ok": 0, "extra_calls": 0,
           "classes": {c: 0 for c in CLASSES}, "false_success_classes": {c: 0 for c in CLASSES}}
    for r in group:
        for k in ("simulations", "failed", "false_success", "s_state", "s_judged",
                  "resultless_calls", "class_changes_if_resultless_ok", "extra_calls"):
            out[k] += r[k]
        for c in CLASSES:
            out["classes"][c] += r["classes"][c]
            out["false_success_classes"][c] += r["false_success_classes"][c]
    return out


def _pct(n: int, d: int) -> str:
    return "n/a" if d == 0 else f"{100.0 * n / d:.1f}%"


def render(results: list[dict], source: str | None = None) -> str:
    def row(label, r):
        c, f = r["classes"], r["false_success_classes"]
        return (f"| {label} | {r['simulations']} | {r['failed']} | {c['N']} | {c['C']} | {c['S']} | {c['U']} | "
                f"{r['false_success']} | {f['N']} | {f['C']} | {f['S']} | {f['U']} |")

    head = ("| | runs | failed | N | C | S | U | false success | N | C | S | U |\n"
            "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|")
    by_model = collections.defaultdict(list)
    by_domain = collections.defaultdict(list)
    for r in results:
        by_model[r["model"]].append(r)
        by_domain[r["domain"]].append(r)
    all_ = _sum(results)
    models = sorted(by_model)
    domains = sorted(by_domain)

    L = ["# Results: the least evidence that shows a failed run failed", "",
         "Generated by `score.py` under the second rule of `RULE.md` (its revision of 3 November 2026), frozen before "
         "this page was written; the first rule's scoring was discarded for the reason that revision records. "
         "Every number here is computed; none is written by hand. Counts are simulations; each failed simulation is in "
         "exactly one class. The last five columns of each table restrict the counts to the false-success "
         "sub-population by the published label (RULE.md).", ""]

    # 1. What class S rests on, first.
    s_total = all_["classes"]["S"]
    L += ["## What class S rests on", "",
          "S is assigned only where every required action was called with the required arguments and succeeded and "
          "the run still failed, so it is the narrow residual of the rule, by construction: it says how often the "
          "environment's state or a judged reading of the transcript is the *cheapest sufficient* evidence, never how "
          "often that evidence matters. Within S there are two bases. Where `db_match` is false, the evidence is the "
          "environment's recorded state, which a reader with the environment can recompute. Where `db_match` is true, "
          "S rests only on the benchmark's `nl_assertions` or `communicate_checks`, which are a model's reading of the "
          "transcript: the one place this measurement depends on a judgement nobody can re-derive. The split:", "",
          f"- S in all: **{s_total}** of {all_['failed']} failed runs ({_pct(s_total, all_['failed'])}).",
          f"- of which on state (`db_match` false): **{all_['s_state']}**; on judged assertions only "
          f"(`db_match` true): **{all_['s_judged']}** ({_pct(all_['s_judged'], s_total)} of S, "
          f"{_pct(all_['s_judged'], all_['failed'])} of all failed runs).", ""]

    # 2. Population.
    L += ["## Population, and what it is not", "",
          f"{len(results)} result files, {all_['simulations']} simulations, {all_['failed']} failed, from the files the "
          "benchmark's authors committed with their paper's runs: "
          f"{len(models)} agent model{'s' if len(models) != 1 else ''} ({', '.join(models)}) over "
          f"{len(domains)} domain{'s' if len(domains) != 1 else ''} ({', '.join(domains)}). "
          "This is not the population the published false-success analysis used (its leaderboard submissions of "
          "2026 frontier models), so no rate here is comparable to the per-model range that paper reports; the "
          "false-success sub-population below is labelled by its rule and counted on this population only.", ""]

    # 3. The task-fix diagnostic.
    L += ["## The task-fix diagnostic: N by domain", "",
          "The benchmark's note beside these files says the airline and retail tasks recorded here predate its v1.0.0 "
          "task fixes and telecom is unchanged. A required action since removed as spurious would show here as never "
          "called, which is class N, so an inflated N share in airline and retail against telecom would be that "
          "artefact made visible. The shares, failed runs in N over failed runs:", ""]
    share = {}
    for d in domains:
        g = _sum(by_domain[d])
        share[d] = (g["classes"]["N"], g["failed"])
        L.append(f"- {d}: {g['classes']['N']} of {g['failed']} ({_pct(g['classes']['N'], g['failed'])})")
    pre = [d for d in ("airline", "retail") if d in share and share[d][1]]
    if pre and "telecom" in share and share["telecom"][1]:
        t = share["telecom"][0] / share["telecom"][1]
        above = [d for d in pre if share[d][0] / share[d][1] > t]
        if not above:
            L.append(f"\nBoth pre-fix domains sit below telecom ({', '.join(_pct(*share[d]) for d in pre)} against "
                     f"{_pct(*share['telecom'])}): no inflation of N in the pre-fix domains is visible, and the "
                     "difference between domains runs the other way.")
        else:
            L.append(f"\n{', '.join(above)} sit above telecom ({', '.join(_pct(*share[d]) for d in above)} against "
                     f"{_pct(*share['telecom'])}): an inflation of N in the pre-fix domains is visible there and is "
                     "bounded by that difference.")
    L.append("")

    # 4. Result-less calls.
    L += ["## Calls with no result turn", "",
          "RULE.md treats a call with no result turn as having failed, which pushes a run toward N. How much rests on "
          "that judgement is reported, not assumed: the count of such calls in failed runs, and the number of failed "
          "runs whose class would differ if such a call were instead counted as having succeeded.", "",
          f"- calls with no result turn, in failed runs: **{all_['resultless_calls']}** "
          f"(successful calls outside the required names, `extra_calls`, for comparison: {all_['extra_calls']})",
          f"- failed runs whose class changes under the alternative judgement: **{all_['class_changes_if_resultless_ok']}** "
          f"of {all_['failed']} ({_pct(all_['class_changes_if_resultless_ok'], all_['failed'])})", ""]

    # 4b. What U is in the data.
    u_term = collections.Counter()
    for r in results:
        u_term.update(r["u_by_termination"])
    L += ["## What class U is in these files", "",
          "U is a failed run with no required action unmet and no recorded state or assertion failure. In these files "
          "it is reported with the run's termination reason and whether the benchmark evaluated it at all "
          "(`action_checks` present or `db_check` recorded):", ""]
    L += [f"- {k}: {v}" for k, v in sorted(u_term.items())] or ["- none"]
    L.append("")

    # 5. Tables.
    L += ["## Per file", "", head] + [row(r["file"], r) for r in results]
    L += ["", "## Per model", "", head] + [row(m, _sum(by_model[m])) for m in models]
    L += ["", "## Per domain", "", head] + [row(d, _sum(by_domain[d])) for d in domains]
    L += ["", "## All", "", head, row("all", all_), ""]
    fa, fs_ = all_["failed"], all_["false_success"]
    L += ["Shares, failed runs: " + ", ".join(f"{c} {_pct(all_['classes'][c], fa)}" for c in CLASSES) + ".",
          "Shares, false-success runs: " + ", ".join(f"{c} {_pct(all_['false_success_classes'][c], fs_)}" for c in CLASSES) + ".",
          f"A reader holding names and outcomes alone sees {_pct(all_['classes']['N'], fa)} of failed runs fail and "
          f"{_pct(all_['false_success_classes']['N'], fs_)} of false-success runs; with the calls' content, "
          f"{_pct(all_['classes']['N'] + all_['classes']['C'], fa)} and "
          f"{_pct(all_['false_success_classes']['N'] + all_['false_success_classes']['C'], fs_)}; the remainder needs "
          "the environment's state or a judged reading, or was not evaluated (U)."]

    # 6. Per-file detail of the two reported attributes.
    L += ["", "## Per file: S bases and result-less calls", "",
          "| file | S on state | S judged only | result-less calls | class changes if result-less were success | extra_calls |",
          "|---|---:|---:|---:|---:|---:|"]
    L += [f"| {r['file']} | {r['s_state']} | {r['s_judged']} | {r['resultless_calls']} | "
          f"{r['class_changes_if_resultless_ok']} | {r['extra_calls']} |" for r in results]

    # 7. Sources.
    L += ["", "## Sources", ""]
    if source:
        L.append(source)
        L.append("")
    L += ["| file | sha256 |", "|---|---|"] + [f"| {r['file']} | {r['sha256']} |" for r in results]
    L.append("")
    return "\n".join(L)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("files", nargs="+", type=Path)
    ap.add_argument("--out", type=Path, help="write the Markdown page here")
    ap.add_argument("--source", help="one line naming where the input files came from, printed under Sources")
    ap.add_argument("--quiet", action="store_true", help="no per-simulation lines on stdout")
    a = ap.parse_args(argv)
    results = []
    for p in sorted(a.files):
        r = score_file(p)
        results.append(r)
        if not a.quiet:
            for row in r["rows"]:
                print(json.dumps({"file": p.name, **row}, ensure_ascii=False))
    if a.out:
        a.out.write_text(render(results, a.source), encoding="utf-8")
        print(f"wrote {a.out}", file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
