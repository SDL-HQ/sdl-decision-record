#!/usr/bin/env python3
"""Mutation evidence: break each behaviour the tests name, and record what fails.

Each mutation is a literal source substitution. The tool copies the whole
tree, applies one mutation to the copy, runs the whole suite there, records
which tests failed, and puts the mutated file back before the next. If the run
changed any other file of the copy, the copy is thrown away and the next row
gets a new one, so a row is measured over this tree and never over what the
row before it left. A mutation that no test catches is written down as
uncaught; it is not hidden and it is not excused.

The tree itself is never mutated. It was: each mutation was applied in place
and restored in a `finally`, and a terminate signal, which is what a stopped
container or a timed-out job sends, runs no `finally`. An interrupted run left
`dr/verify.py` with its counts comparison switched off, in the tree, with
nothing to say so but `git status`. The tool that shows the verifier is strict
was the one thing that could leave it lenient. Now the only file a run writes
in the tree is the table, and not even that if the code or tests changed while
the mutations ran.

    python3 tools/mutate.py            # run all, write tests/MUTATIONS.md
    python3 tools/mutate.py --only M3  # one mutation, print the failing tests

One run is one unmutated suite run and then one per row, and a machine with two
cores does about a row every two and a half minutes whatever --jobs says. So a
run can be split across machines and put together afterwards:

    python3 tools/mutate.py --shard 3/8 --results shard-3.json   # every eighth row from the third
    python3 tools/mutate.py --assemble <a folder of those>       # write the table from all eight

A shard writes what it measured and not the table. Assembling refuses unless
the results are of the tree in hand, of one environment, and hold every row
exactly once, so a table put together this way is the table one run would have
written.

The report is generated from what pytest actually printed. Nothing in it is
typed by hand.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import concurrent.futures
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import List

ROOT = Path(__file__).resolve().parents[1]


@dataclass
class Mutation:
    id: str
    file: str
    old: str
    new: str
    breaks: str


MUTATIONS: List[Mutation] = [
    Mutation("M01", "dr/verify.py", "terminal = verify_chain(loaded)", 'terminal = record["ledger"]["terminal_hash"]; verify_chain(loaded[:1])', "chain: the terminal hash is taken from the record instead of re-derived"),
    Mutation("M02", "dr/verify.py", 'if derived["counts"] != record["counts"]:', "if False:", "decisions: counts are not compared"),
    Mutation("M03", "dr/verify.py", 'elif supported != record["profile"]:', "elif False:", "profile: the declared profile is trusted"),
    Mutation("M04", "dr/verify.py", 'if derived.get("benchmark") == record.get("benchmark"):', "if True:", "correctness: the benchmark block is trusted"),
    Mutation("M05", "dr/verify.py", '        if "unknown" in states or self.missing_core():\n            return NOT_ESTABLISHED\n', "", "verdict: unknown counts as established"),
    Mutation("M06", "dr/verify.py", "                absent.append(name)\n                continue", "                continue", "retained: an absent retained file is ignored (established instead of unknown)"),
    Mutation("M07", "dr/verify.py", 'expected != row["input_digest"]', "False", "retained: inputs are not checked against the rows' digests"),
    Mutation("M08", "dr/verify.py", 'report.add("signature", "established" if ok else "failed", detail)', 'report.add("signature", "established", detail)', "signature: a failed signature is reported as established"),
    Mutation("M09", "dr/registry.py", 'if status == "revoked":', "if False:", "signing_trust: a revoked key is honoured"),
    Mutation("M10", "dr/rows.py", "prev_hash.encode(\"utf-8\") + row_payload(row)", 'prev_hash.encode("utf-8")', "chain: the row hash no longer covers the row's contents"),
    Mutation("M11", "dr/rows.py", 'if row["prev_hash"] != prev:', "if False:", "chain: linkage between rows is not checked"),
    Mutation("M12", "dr/rows.py", "    if extra:\n        d.append(f\"row {index}: undeclared keys {extra}\")", "    if False:\n        d.append(f\"row {index}: undeclared keys {extra}\")", "rows: undeclared row keys are accepted"),
    Mutation("M13", "dr/derive.py", "    if n == len(rows):\n        return PROFILE_BENCHMARK\n    return None", "    if n == len(rows):\n        return PROFILE_BENCHMARK\n    return PROFILE_PRODUCTION", "profile: a mixed ledger is treated as production"),
    Mutation("M14", "dr/derive.py", 'if r["outcome"] == r["label"]:', "if True:", "correctness: every decision counts as agreeing"),
    Mutation("M15", "dr/verify.py", 'if derived["deciders"] != [expected_decider]:', "if False:", "decisions: the decider identity is not checked against the rows"),
    Mutation("M16", "dr/verify.py", "    if undeclared:\n        problems.append", "    if False:\n        problems.append", "decisions: an outcome outside the declared vocabulary is accepted"),
    Mutation("M17", "dr/record.py", '    if extra:\n        d.append(f"undeclared keys {extra}"', '    if False:\n        d.append(f"undeclared keys {extra}"', "document: undeclared record keys are accepted"),
    Mutation("M18", "emitters/toolgate.py", '            if arg not in declared:\n                return "DENY", self._why("arg_undeclared", arg), None', "            if arg not in declared:\n                pass", "toolgate: an undeclared argument is allowed through"),
    Mutation("M19", "emitters/ratelimit.py", "if in_window > self.max:", "if in_window > self.max + 1:", "ratelimit: off by one on the window limit"),
    Mutation("M20", "emitters/classrouter.py", 'if dest["redactable"]:', "if True:", "classrouter: a non-redactable destination redacts instead of denying"),
    Mutation("M21", "dr/verify.py", '(outcome, reason) != (row["outcome"], row["reason"])', 'outcome != row["outcome"]', "replay: the reason is not compared"),
    Mutation("M22", "dr/signing.py", 'UNSIGNED_FIELDS = ("payload_hash", "signature")', 'UNSIGNED_FIELDS = ("payload_hash", "signature", "counts")', "signing: counts are left outside the signature"),
    Mutation("M23", "dr/verify.py", 'if record["payload_hash"] != payload_hash(record):', "if False:", "document: payload_hash is not recomputed"),
    Mutation("M24", "dr/verify.py", 'elif len(loaded) != record["ledger"]["row_count"]:', "elif False:", "chain: the signed row count is not compared"),
    Mutation("M25", "dr/emit.py", "        rows = load_rows(self.directory / LEDGER_FILE, self.directory)", "        rows = load_rows(self.directory / LEDGER_FILE, self.directory)[:0] or load_rows(self.directory / LEDGER_FILE, self.directory)", "emit: (control) a no-op rewrite; must change nothing"),
    Mutation("M26", "dr/verify.py", '    elif supported == derive.PROFILE_BENCHMARK:\n        # The content supports', '    elif False:\n        # The content supports', "correctness: a production declaration over labelled rows is excused"),
    # tonight: completeness, receipts, streams, witnesses, keyed digests, selective disclosure
    Mutation("M27", "dr/receipts.py", "    if seq > len(rows):\n        return \"missing\"", "    if False:\n        return \"missing\"", "receipts: a receipt for a decision beyond the ledger is not reported missing"),
    Mutation("M28", "dr/receipts.py", 'if row["row_hash"] != receipt["row_hash"]:', "if False:", "receipts: the receipted row_hash is not compared with the row"),
    Mutation("M29", "dr/receipts.py", "    if not ok:\n        return \"invalid\", \"the receipt's signature does not verify\"", "    if False:\n        return \"invalid\", \"the receipt's signature does not verify\"", "receipts: a forged receipt is accepted"),
    Mutation("M30", "dr/receipts.py", 'if receipt["record_id"] != record["record_id"]:', "if False:", "receipts: a receipt for another run is applied to this one"),
    Mutation("M31", "dr/verify.py", '        report.add("completeness", "failed", f"refuted:', '        report.add("completeness", "n/a", f"refuted:', "completeness: a refuted record is reported as not claimed"),
    Mutation("M32", "dr/verify.py", 'so at least {highest - len(rows)} acknowledged', 'so at least {highest - len(rows) - 1} acknowledged', "completeness: the gap is under-counted by one"),
    Mutation("M33", "dr/stream.py", 'if computed != st["prev_record_hash"]:', "if False:", "stream: the link to the prior record's payload_hash is not checked"),
    Mutation("M34", "dr/stream.py", 'if st["first_decision"] != expected_first:', "if False:", "stream: decision numbering across records is not checked"),
    Mutation("M35", "dr/witness.py", "    if not ok:\n        return \"failed\", \"the witness signature does not verify\"", "    if False:\n        return \"failed\", \"the witness signature does not verify\"", "witness: a forged witness statement is accepted"),
    Mutation("M36", "dr/witness.py", 'if statement["record_payload_hash"] != record["payload_hash"]:', "if False:", "witness: a statement about another record is accepted for this one"),
    Mutation("M37", "dr/rows.py", '        if not is_keyed_digest(row["input_digest"]):', "        if False:", "rows: a v2 row may carry an unkeyed digest"),
    Mutation("M38", "dr/verify.py", 'expected = keyed_input_digest(salt, item.get("input")) if salt is not None else digest_obj(item.get("input"))', 'expected = keyed_input_digest(salt, item.get("input")) if salt is not None else digest_obj(item.get("input")); expected = row["input_digest"]', "retained: keyed inputs are not checked against the rows' digests"),
    Mutation("M39", "dr/verify.py", "            report.add(\"retained\", \"unknown\", f\"named by the record and not present in this copy", "            report.add(\"retained\", \"established\", f\"named by the record and not present in this copy", "retained: an absent retained file is established"),
    Mutation("M40", "emitters/toolgate.py", 'return kind if self.coarse else f"{kind}:{arg}"', 'return f"{kind}:{arg}"', "toolgate: coarse reasons still name the argument"),
    Mutation("M41", "dr/emit.py", "if ext is not None and self.retain_ext:", "if ext is not None:", "emit: retain_ext=False still writes ext"),
    Mutation("M42", "dr/stream.py", "        if len(keys) > 1:", "        if False:", "stream: two different records at one seq (a fork) are not reported"),
    Mutation("M43", "emitters/opa.py", '                p = self.dir / f"m{i:04d}.rego"', "                p = self.dir / name; p.parent.mkdir(parents=True, exist_ok=True)", "opa: a bundle file is written where the policy names it, so a record chooses a path on the machine that replays it"),
    Mutation("M44", "emitters/_limits.py", "        raise EngineTimeout(what) from None", '        return subprocess.CompletedProcess(cmd, 2, "", what)', "limits: an engine stopped at the limit is handed back as an engine error, which a decider records as a decision"),
    Mutation("M45", "emitters/opa.py", "    if flagged:  # G3: the engine's own statement", "    if False:  # G3: the engine's own statement", "opa: only the list kept here is refused, not the builtins the engine itself marks non-deterministic"),
    Mutation("M46", "emitters/opa.py", "        self._remove = weakref.finalize(self, shutil.rmtree, str(self.dir), True)", "        self._remove = lambda: None", "opa: the decider's folder, with the policy and the caller's entities, is left on the machine"),
    Mutation("M47", "dr/emit.py", "        if enforcing is not None and enforcing != self.policy_digest:", "        if False:", "emit: a row is written though the decider states it decided under another policy"),
    Mutation("M48", "dr/emit.py", "        if self._attestations is not None and decided_by_decider and enforcing is None:", "        if False:", "emit: an attested decision is written with no statement from the decider of its policy"),
    Mutation("M49", "dr/attest.py", '"policy_digest": enforcing, "decider"', '"policy_digest": row["policy_digest"], "decider"', "attest: the decider signs the policy digest copied from the producer's row, so the verifier compares a value with a copy of itself"),
    Mutation("M50", "emitters/opa.py", '        live["bundle"] = {name: self.files[name].read_text(encoding="utf-8") for name in self._document["bundle"]}', '        live["bundle"] = dict(self._document["bundle"])', "opa: the decider states the document it was built from and not what the engine reads at the decision"),
    Mutation("M51", "emitters/cedar_conformance.py", '        self._seen[rel] = "sha256:" + hashlib.sha256(raw).hexdigest()\n        return raw.decode("utf-8")', '        return raw.decode("utf-8")', "cedar corpus: the decider states the digests it was handed and not the bytes it read"),
    Mutation("M52", "dr/attest.py", '        if a.get("payload_hash") != payload_hash(a):', "        if False:", "attest: the registry is asked about the hash an attestation states, so a revoked decider key is honoured for a new attestation stating a trusted one's hash"),
    Mutation("M53", "dr/emit.py", '    if arrival.get("payload_hash") != payload_hash(arrival):', "    if False:", "emit: the gate asks the registry about the hash an arrival states, not the hash of the arrival"),
    Mutation("M54", "tools/arrive.py", '        if a.get("payload_hash") != payload_hash(a):', "        if False:", "arrive: the verifier asks the registry about the hash an arrival states, not the hash of the arrival"),
    Mutation("M55", "emitters/cedar_conformance.py", '        if rel not in self._document["files"]:', "        if False:", "cedar corpus: an input chooses the file its decision is made on, named by the policy or not"),
    Mutation("M56", "emitters/opa_conformance.py", '            if rel not in self._document["files"]:', "            if False:", "opa corpus: an input chooses the file its decision is made on, named by the policy or not"),
    Mutation("M57", "dr/corpus.py", "    if name not in allowed:", "    if False:", "corpus table: a policy names any root at all, so the record chooses a path or a variable of the reader's machine and all three deciders and rederive lose the check at once (was the cedar decider's own copy, and the refusal prints its value"),
    Mutation("M58", "dr/corpus.py", "        root = HERE / VENDORED_CEDAR", "        root = Path(VENDORED_CEDAR)", "corpus table: the vendored corpus resolves against the working directory instead of the module's own location, so the same record re-derives differently depending on where the reader stood (was the opa decider's own copy, and the refusal prints its value"),
    Mutation("M59", "tools/record_files.py", "    rows = [strict_loads(l) for _, l in read_jsonl(run / name, root=run)]", '    rows = [strict_loads(l) for _, l in read_jsonl(run / "decisions.jsonl", root=run)]', "rederive: the ledger is read by a fixed file name and not the one the record names"),
    Mutation("M60", "tools/record_files.py", '    if terminal != ledger.get("terminal_hash") or len(rows) != ledger.get("row_count"):', "    if False:", "rederive: rows that do not end at the record's terminal hash are re-derived and reported on as the record's"),
    Mutation("M61", "tools/record_files.py", "        if digest != retained[kept]:", "        if False:", "rederive: a policy or inputs file other than the one the record retains by digest is re-derived from"),
    Mutation("M62", "tools/verify_arrival.py", '    if POLICY_FILE not in retained or report.state("retained") != "established":', "    if False:", "arrival: a file called policy.json that the record does not name, or does not cover in this copy, is read as its policy"),
    Mutation("M63", "tools/verify_arrival.py", 'if r.get("policy_digest") == under\n               and not (', "if not (", "arrival: a row under another policy is held to the retained policy's requirement"),
    Mutation("M64", "dr/receipts.py", '    if receipt["payload_hash"] != payload_hash(receipt):', "    if False:", "receipts: the registry is asked about the hash a receipt states, so a revoked key is honoured for a new receipt that states a trusted one's hash"),
    Mutation("M65", "dr/witness.py", '    if statement["payload_hash"] != payload_hash(statement):', "    if False:", "witness: the registry is asked about the hash a statement states, so a revoked witness key is honoured for a new statement that states a trusted one's hash"),
    Mutation("M66", "tools/corpus_coverage.py", "    _, rows, policy, lines = the_records_own(run)\n", "    import json as _j\n    policy = _j.loads((run / \"policy.json\").read_text())\n    lines = [_j.loads(l) for l in open(run / \"inputs.jsonl\")]\n    rows = [_j.loads(l) for l in open(run / \"decisions.jsonl\")]\n", "corpus_coverage: the policy, inputs and rows are read by file name and not checked against the record"),
    Mutation("M67", "emitters/sir.py", "        self._reported = self._configuration(verdict)\n        status", "        self._configuration(verdict)\n        status", "sir: the decider states the configuration the gate had at construction and not the one it reported for the decision"),
    # M68-M73: the four guards the hostile-record pass of 23 November 2026 asked
    # for, and the two escapes. Each old/new pair below was applied to the fixed
    # tree one at a time and the named test failed, before it was written here.
    Mutation("M68", "dr/verify.py", "            if p.is_symlink() or not _inside_run_directory(directory, p):", "            if False:", "verify: a retained name that is a link out of the run directory is followed, hashed and reported as the record's own file"),
    Mutation("M69", "dr/record.py", "    return not _CONTROL_IN_A_NAME.search(p)", "    return True", "record: a retained name or a ledger path carrying a control character is accepted, so a record can forge a line in the verifier's output"),
    Mutation("M70", "dr/verify.py", "    return name if is_safe_name(name) else repr(name)", "    return name", "verify: a record-chosen name is printed unescaped, so the renderer depends on validation for its own safety"),
    Mutation("M71", "tools/rederive.py", "        return _main(argv)\n    except Exception as exc:", "        return _main(argv)\n    except ZeroDivisionError as exc:", "rederive: a fault leaves the process at 1, which is also its verdict for a re-derivation that disagrees with the record"),
    Mutation("M72", "tools/rederive.py", '    allowed = _corpus.NAMES_BY_CORPUS.get(policy.get("corpus"))', "    allowed = _corpus.CEDAR_NAMES + _corpus.OPA_NAMES  # noqa", "rederive: the names allowed are not chosen by the corpus the policy names, so an OPA record is read under a Cedar root and the other way about (was: a literal path taken verbatim, so a record names a directory on the reader's machine"),
    Mutation("M73", "tools/rederive.py", """line(f"{res['run']}  mode={res['mode']!r}  rows={res['rows']}")""", """print(f"{res['run']}  mode={res['mode']}  rows={res['rows']}")""", "rederive: the steps report echoes the record's canonicalise string raw, so a record can forge a line there"),
    # M74-M77: the second hostile-record pass, 24 November 2026. The first pass's
    # containment guard was applied to `retained` and not to the ledger, and the
    # escape discipline covered the decisions detail and not the replay one, so
    # three of these four are the same defect at a site that was missed.
    Mutation("M74", "dr/verify.py", "    if ledger_path.is_symlink() or not _inside_run_directory(directory, ledger_path):", "    if False:", "verify: the ledger may be a link to a file outside the run directory, and the run still reports established"),
    Mutation("M75", "dr/canonical.py", '    if len(data) > cap:\n        raise LedgerTooLarge(\n            f"{one_line(where)} is longer than the {cap} bytes this reader reads; "', '    if False:\n        raise LedgerTooLarge(\n            f"{one_line(where)} is longer than the {cap} bytes this reader reads; "', "canonical: a file a record names is read with no bound, so a record chooses the reader's memory; /proc states a size of 0 and hands over more, and a file can grow between the stat and the read"),
    Mutation("M76", "dr/receipts.py", '    if not isinstance(receipt["ts"], str) or not TS_RE.match(receipt["ts"]):', "    if False:", "receipts: a receipt's ts is unchecked and reaches the verifier's output, so a signed receipt forges a property line and a verdict"),
    Mutation("M77", "dr/verify.py", 'the record names {_shown(expected)}; replaying', 'the record names {expected}; replaying', "verify: (control) the replay detail shows the record's decider id through _shown rather than raw. Report.add escapes every detail at the boundary, so measured, both forms are one line and neither can forge one: this site escape is defence in depth against a future printer that bypasses the boundary, which has happened twice, and it changes nothing a test can see while the boundary holds. Zero failures is the correct result"),
    # M78-M80: the third pass, 24 November 2026. M78 is the one that matters: it
    # holds the boundary every property detail passes through, so no document
    # kind can end a line, rather than holding each site that composes one.
    Mutation("M78", "dr/verify.py", '"detail": _one_line(detail)', '"detail": detail', "verify: a property detail is printed with whatever a record, receipt, witness, attestation or prior record put in it, so any of them can forge a line that reads as the verifier's own"),
    Mutation("M79", "dr/verify.py", "                        RecursionError, RegistryUnreadable, SignatureCheckRaised)", "                        RegistryUnreadable, SignatureCheckRaised)", "verify: a supplied document nested deeply enough is reported as a fault in the verifier and denies a verdict on the whole run"),
    Mutation("M80", "tools/rederive.py", "        differing = _corpus.files_that_differ(rp, files)", "        differing = [f for f, want in files.items() if _corpus.files_that_differ((rp / f).parent, {Path(f).name: want})]", "rederive: each corpus file is read beneath the directory its own name leads to, so the root the reader holds it to is one the record chose and an absolute or climbing name is read where it points"),
    # M81-M85: the fourth pass, 24 November 2026. It confirmed the boundary in
    # Report.add holds, and broke the tools that print without a Report, and found
    # the ledger containment guard at one of six call sites. M81 is the one that
    # matters: the refusal is in the reader every ledger read goes through.
    Mutation("M81", "dr/canonical.py", "    if not stat.S_ISREG(st.st_mode):", "    if False:", "canonical: a ledger that is not a regular file is read: a link escapes the directory, a FIFO hangs the tool indefinitely, and a device has st_size 0 so it passes the byte bound and is read until the process is killed"),
    Mutation("M83", "tools/corpus_coverage.py", "        return _main(argv)\n    except Exception as exc:", "        return _main(argv)\n    except ZeroDivisionError as exc:", "corpus_coverage: a ledger line that is not JSON leaves a raw traceback where every other reader tool reports a verdict"),
    # M86-M88: the fifth pass, 24 November 2026. Class 1 held under it; these are
    # the two classes that did not. M86 is the containment that read_jsonl cannot
    # do for itself, and M87 and M88 are a document's own defect reported as ours.
    Mutation("M86", "tools/verify_arrival.py", "    if not inside(directory, p):", "    if False:", "verify_arrival: the record's ledger path is read without containment, so ../OUTSIDE or an absolute path is read and a parse error from it carries its content to stdout"),
    Mutation("M87", "dr/rows.py", "        except RecursionError as exc:", "        except ZeroDivisionError as exc:", "rows: a ledger row nested past the limit is reported as a fault in the verifier rather than as the ledger's own unparseable line"),
    Mutation("M88", "dr/verify.py", "    except (OSError, ValueError, RecursionError) as exc:", "    except (OSError, ValueError) as exc:", "verify: a prior record nested past the limit is reported as a fault in the verifier rather than as the prior's own defect"),
    # M89-M91: the sixth pass, 24 November 2026. M89 is the one that matters: it
    # is the only finding in six passes that produced a WRONG VERDICT -- a FAILED
    # record read ESTABLISHED at exit 0, because a state fell through to an else.
    Mutation("M89", "dr/verify.py", '            if state == "established":\n                report.add("stream", "established"', '            if state != "failed" and state != "unknown":\n                report.add("stream", "established"', "verify: an unrecognised stream state is read as established, so a failed record verifies at exit 0"),
    Mutation("M90", "dr/canonical.py", "_FLAGS = (os.O_RDONLY | os.O_NONBLOCK", "_FLAGS = (os.O_RDONLY", "canonical: a FIFO a record names blocks the reader on open, so verify_arrival and rederive wait for a writer that never comes. M90 tested digest_file's own regular-file check until the two readers went through one function, which made it M81"),
    Mutation("M92", "dr/canonical.py", "| getattr(os, \"O_NOFOLLOW\", 0) | getattr(os, \"O_NOCTTY\", 0))", "| getattr(os, \"O_NOCTTY\", 0))", "canonical: a symlink a record names is followed out of the directory, and by the kernel rather than by a check, so nothing in the reader sees it"),
    Mutation("M93", "dr/canonical.py", "nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY\n                              | getattr(os, \"O_NOFOLLOW\", 0), dir_fd=here)", "nxt = os.open(part, os.O_RDONLY | os.O_DIRECTORY, dir_fd=here)", "canonical: a component of a name a record gives is opened following links, so a linked directory takes the read out of the record: /proc/self through one gave up 33,938 bytes of the reader's environment"),
    Mutation("M102", "dr/output.py", "    (to or sys.stdout).write(one_line(text) + end)", "    (to or sys.stdout).write(text + end)", "output: a line is written without escaping, so every field a document wrote reaches the reader as the tool's own text and the eight fields five passes found are open again at once"),
    Mutation("M100", "dr/cli.py", "        raise SystemExit(USAGE_ERROR)", "        raise SystemExit(2)", "cli: a usage error exits 2, which is FAILED in dr.verify and verify_arrival, so a script reading a mistyped command reads it as a verdict about a record"),
    Mutation("M101", "dr/cli.py", "    line(message, to=sys.stderr)\n    raise SystemExit(code)", "    raise SystemExit(message)", "cli: a refusal exits with its message instead of a code its table defines, which exits 1 whatever 1 means in that tool"),
    Mutation("M103", "dr/canonical.py", '    if len(data) > cap:\n        raise LedgerTooLarge(\n            f"{one_line(str(name))} would be {len(data)} bytes and this writer "', "    if False:\n        raise LedgerTooLarge(\n            f\"{one_line(str(name))} would be {len(data)} bytes and this writer \"", "canonical: a write beneath a directory a caller named has no bound"),
    Mutation("M104", "dr/canonical.py", "        mode = _a_file_that_is_there(last, here, name)", "        mode = _a_file_that_is_there(last, here, name) if last in os.listdir(here) else 0o644", "canonical: a write_named to a name the directory does not hold creates it, so a mistyped name becomes a file a record appears to carry"),
    Mutation("M105", "tools/truncate.py", 'cli.refuse(f"{out_dir} is there already; this tool will not remove it", REFUSED)', "shutil.rmtree(out_dir)", "truncate: an output directory a caller named is removed before anything is validated, which is what it did until 28 November 2026"),
    Mutation("M106", "tools/truncate.py", 'write_named(out_dir, "record.json", json.dumps(sign_record(record, private_key_pem), indent=2, sort_keys=True) + "\\n")', '(out_dir / "record.json").write_text(json.dumps(sign_record(record, private_key_pem), indent=2, sort_keys=True) + "\\n")', "truncate: the re-signed record is written with a path method, which follows a link, so a record whose record.json is a link is re-signed somewhere else"),
    Mutation("M109", "tools/cedar_engine_drift.py", '        engine_name(r.get("engine"), str(f))', "        pass", "cedar drift: the engine name out of a results file is not checked, so merge writes a file wherever the file says, including over one that is there"),
    Mutation("M110", "tools/opa_engine_drift.py", '        engine_name(r.get("engine"), str(f))', "        pass", "opa drift: the engine name out of a results file is not checked, so merge writes a file wherever the file says"),
    Mutation("M111", "tools/cedar_engine_drift.py", '    body = json.loads(read_argument(path).decode("utf-8"))', "    body = json.loads(path.read_text())", "cedar drift: digest reads a path the caller named without the two entry points, so a link or a device is followed and the read has no bound"),
    Mutation("M112", "tools/opa_engine_drift.py", '    body = json.loads(read_argument(path).decode("utf-8"))', "    body = json.loads(path.read_text())", "opa drift: digest reads a path the caller named without the two entry points"),
    Mutation("M113", "dr/output.py", "    (to or sys.stdout).write(one_line(text) + end)", "    (to or sys.stdout).write(\"\\n\".join(one_line(part) for part in text.split(\"\\n\")) + end)", "output: a line is escaped piece by piece between its line feeds, so a line feed inside a document's string ends the tool's line and the record writes the next one"),
    Mutation("M114", "dr/canonical.py", '    return "".join(c if c.isprintable() else repr(c)[1:-1] for c in s)', '    return "".join(c if not (ord(c) < 32 or ord(c) == 127) else repr(c)[1:-1] for c in s)', "one_line: only the C0 controls and DEL are escaped, so the Unicode line separators, the C1 controls and the direction marks pass through and a reader that splits a tool's output on line boundaries reads a record's line as the tool's"),
    Mutation("M115", "dr/corpus.py", "            raw = read_named(root, name)", "            raw = (Path(root) / name).read_bytes()", "corpus: a file a conformance policy names is read wherever the name points, so an absolute name is read off the reader's machine and a FIFO stops the verifier"),
    Mutation("M116", "emitters/cedar_conformance.py", "        differing = _corpus.files_that_differ(self.root, policy[\"files\"])", "        differing = [p for p, want in policy[\"files\"].items() if not (self.root / p).exists() or \"sha256:\" + hashlib.sha256((self.root / p).read_bytes()).hexdigest() != want]", "cedar_conformance: the decider checks its corpus by joining each name the policy gives to the root and reading there, as it did before the names were held to the root"),
    Mutation("M117", "emitters/opa_conformance.py", "        differing = _corpus.files_that_differ(self.root, policy[\"files\"])", "        differing = [p for p, want in policy[\"files\"].items() if not (self.root / p).exists() or \"sha256:\" + hashlib.sha256((self.root / p).read_bytes()).hexdigest() != want]", "opa_conformance: the decider checks its corpus by joining each name the policy gives to the root and reading there, as it did before the names were held to the root"),
    Mutation("M118", "emitters/cedar_lean.py", "        differing = _corpus.files_that_differ(self.root, policy[\"files\"])", "        differing = [p for p, want in policy[\"files\"].items() if not (self.root / p).exists() or \"sha256:\" + hashlib.sha256((self.root / p).read_bytes()).hexdigest() != want]", "cedar_lean: the decider checks its corpus by joining each name the policy gives to the root and reading there, as it did before the names were held to the root"),
    Mutation("M119", "tools/truncate.py", "            if not (stat.S_ISREG(mode) or stat.S_ISDIR(mode)):", "            if False:", "truncate: a run holding a link or a FIFO is copied, so the output is created before anything refuses and a link is no longer stopped at the door"),
    Mutation("M120", "dr/canonical.py", "        tmp = f\".{secrets.token_hex(8)}.writing\"\n        try:\n            out = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | _NOFOLLOW, mode, dir_fd=here)", "        tmp = last\n        try:\n            out = os.open(tmp, os.O_WRONLY | os.O_TRUNC | _NOFOLLOW, mode, dir_fd=here)", "write_named: the data is written into the file that is there, so a file with a second name elsewhere is changed under that name too, and a write that stops half way leaves neither the old bytes nor the new"),
    # M121-M132: the review of 28 November 2026 on 6e2a47b. M121 to M124 are the
    # seam: a prior is used only when it is the predecessor and its ledger is the
    # one it signs, and its end is a lower bound only when it is before this
    # record's first arrival. M125 to M129 are a read this reader declines, at the
    # five places it was a fault instead of a property's state.
    Mutation("M121", "tools/verify_arrival.py", "    if state != \"established\":\n        return None, \"the prior supplied is not the record", "    if False:\n        return None, \"the prior supplied is not the record", "verify_arrival: any record's directory is taken as the prior, so one whose rows name a later arrival moves the range past an arrival this record left out and the range reads established"),
    Mutation("M122", "tools/verify_arrival.py", "    if (terminal, len(prior_rows)) != signed:", "    if False:", "verify_arrival: the prior's ledger is not held to the terminal hash its record signs, so rows written beside the true predecessor's record set where the range begins"),
    Mutation("M123", "tools/arrive.py", "        elif prior_named[-1] >= lo:", "        elif False:", "arrive: a prior ending at or after this record's first arrival sets the lower bound anyway, so the range leaves out the record's own rows or is empty, and an empty range is established"),
    Mutation("M124", "tools/verify_arrival.py", "        arrivals = arrive.load(directory / arrive.ARRIVALS_FILE, root=directory) if in_record else arrive.load(arrival_log)", "        arrivals = arrive.load(directory / arrive.ARRIVALS_FILE if in_record else arrival_log)", "verify_arrival: the record's own arrivals file is read as a path the reader was given, which follows a link, after retained read the same name beneath the directory"),
    Mutation("M125", "dr/verify.py", "        report.add(\"invocation\", \"unknown\", f\"this reader declined to read a file it needed: {exc}\")\n        return\n", "        report.add(\"invocation\", \"unknown\", f\"this reader declined to read a file it needed: {exc}\")\n", "verify: a decider registry or attestations file past the reader's limit records invocation unknown and carries on to a name that was never bound, so the command exits 3 as a fault in the verifier"),
    Mutation("M126", "dr/registry.py", "    except (OSError, ValueError, RecursionError, ReaderDeclined) as exc:", "    except (OSError, ValueError) as exc:", "registry: a registry past the reader's limit, or nested past what it parses, is not an unreadable registry, so it reaches the command's guard and exits 3 instead of leaving trust unknown"),
    Mutation("M127", "tools/verify_arrival.py", "    except ReaderDeclined as exc:\n        return not_judged(f\"this reader declined to read {RECORD_FILE}: {exc}\")", "    except ZeroDivisionError as exc:\n        return not_judged(f\"this reader declined to read {RECORD_FILE}: {exc}\")", "verify_arrival: the second read of record.json has no handler for the reader's limit, so a record dr.verify reports NOT ESTABLISHED at exit 1 is a fault in the verifier at exit 3 here"),
    Mutation("M128", "dr/verify.py", "        except ReaderDeclined as exc:\n            state, detail = \"unknown\", f\"this reader declined to read it: {exc}\"", "        except ZeroDivisionError as exc:\n            state, detail = \"unknown\", f\"this reader declined to read it: {exc}\"", "verify: a receipt past the reader's limit reaches the command's guard and exits 3, so one oversized receipt denies a verdict on the whole run"),
    Mutation("M129", "tools/verify_arrival.py", "        except ReaderDeclined as exc:\n            report.add(\"arrival\", \"unknown\", f\"this reader declined to read the attester's copy", "        except ZeroDivisionError as exc:\n            report.add(\"arrival\", \"unknown\", f\"this reader declined to read the attester's copy", "verify_arrival: the attester's copy of the log past the reader's limit is a fault in the verifier at exit 3 instead of arrival unknown"),
    Mutation("M130", "tools/rederive.py", "    if a.json:\n        document(res, indent=1)\n        return status", "    if a.json:\n        document(res, indent=1)\n        return 0", "rederive: --json leaves at 0 before the result is looked at, so a record the tool does not drive, or one that differs, exits 2 or 1 as text and 0 as JSON"),
    Mutation("M131", "tools/arrive.py", "        if a.get(\"input_digest\") != plain[r[\"seq\"]]:", "        if a[\"input_digest\"] != plain[r[\"seq\"]]:", "arrive: an arrival with no input_digest is a KeyError, so a damaged log leaves the command at exit 3 as a fault in the verifier instead of failing arrival"),
    Mutation("M132", "dr/verify.py", "    except RecursionError:\n        # A record nested past what this reader parses is a record that could", "    except ZeroDivisionError:\n        # A record nested past what this reader parses is a record that could", "verify: a record.json nested past what the reader parses reaches the outer guard and is printed as a fault in the verifier, when the record could not be read"),
    # M133-M136: the review of 29 November 2026 on 1a06141.
    Mutation("M133", "tools/arrive.py", "            if keyed_input_digest(salt, by_seq[r[\"seq\"]]) != r[\"input_digest\"]:", "            if False:", "arrive: an input beside a keyed record is taken as the row's without recomputing the row's digest from it, so inputs the attester signed stand in for inputs the rows decided and arrival reads established"),
    Mutation("M134", "tools/rederive.py", "        if isinstance(exc, ReaderDeclined):\n            # A file past this reader's own limit. Nothing was re-derived, so", "        if False:\n            # A file past this reader's own limit. Nothing was re-derived, so", "rederive: a file past the reader's limit is printed as VERIFIER ERROR, a fault in the tool, in each of its three modes"),
    Mutation("M135", "tools/corpus_coverage.py", "        if isinstance(exc, ReaderDeclined):\n            # A file past this reader's own limit: nothing was measured, and", "        if False:\n            # A file past this reader's own limit: nothing was measured, and", "corpus_coverage: a file past the reader's limit is printed as VERIFIER ERROR, a fault in the tool"),
    Mutation("M136", "tools/truncate.py", "        shutil.rmtree(work, ignore_errors=True)\n        raise", "        raise", "truncate: a truncation that does not finish leaves its copy of the run behind, beside a message saying nothing was signed"),
    # M137-M141: the second measurement of 29 November 2026 on 2d3dabd.
    Mutation("M137", "tools/record_files.py", "    _held_to_the_rows(rows, policy, lines)\n    return record, rows, policy, lines", "    return record, rows, policy, lines", "record_files: the retained policy and inputs are held to the record's digests and not to the rows, so rederive reports agreement against a policy no row names"),
    Mutation("M138", "tools/record_files.py", "    except (ValueError, RecursionError) as exc:\n        raise NotTheRecords(f\"the policy or the inputs the record retains cannot be read as JSON", "    except ZeroDivisionError as exc:\n        raise NotTheRecords(f\"the policy or the inputs the record retains cannot be read as JSON", "record_files: a retained policy that is not JSON, or an input nested past what the reader parses, reaches the tools' outer guard and is printed as a fault in the verifier"),
    Mutation("M139", "tools/rederive.py", "    except (*cli.NOT_READ, EngineDied, EngineTimeout) as exc:\n        why = (f\"the policy or the inputs the record retains are not in a form this tool drives: \"", "    except ZeroDivisionError as exc:\n        why = (f\"the policy or the inputs the record retains are not in a form this tool drives: \"", "rederive: a policy or an input of a shape the tool does not expect is a KeyError or a TypeError at its outer guard, printed as a fault in the verifier"),
    Mutation("M140", "tools/corpus_coverage.py", "    except (*cli.NOT_READ, EngineDied, EngineTimeout) as exc:\n        # What the record's policy and inputs say is the producer's.", "    except ZeroDivisionError as exc:\n        # What the record's policy and inputs say is the producer's.", "corpus_coverage: a request or policy text of a shape the tool does not expect is printed as a fault in the verifier"),
    Mutation("M141", "tools/record_files.py", "    if not isinstance(policy, dict) or not all(isinstance(l, dict) for l in lines):", "    if False:", "record_files: a retained policy or inputs line that is not an object is passed on to code that asks it for a member, and the refusal names an AttributeError instead of the file"),
    # 30 November 2026, the outside review of 3c31b0c: one retained policy, and rows that name two.
    Mutation('M142', 'dr/verify.py', '    if len(carried) > 1:\n        report.add("replay", "unknown"', '    if False:\n        report.add("replay", "unknown"', 'replay: rows that name a policy the record does not retain are re-decided under the one it does, and replay reads established for them'),
    Mutation('M143', 'tools/record_files.py', '    if len(carried) != 1:', '    if False:', "record_files: a retained policy that is one of several the rows carry is taken as the run's, so rederive and corpus_coverage report on rows decided under another"),
    Mutation('M144', 'tools/rederive.py', '        if "seq" not in x:      # the salt line of a keyed record, which is not an input\n            continue\n', '', "rederive: the steps report takes a keyed record's salt line for an input and refuses the record"),
    Mutation('M145', 'tools/rederive.py', '        digest_ok = (keyed_input_digest(salt, raw) if salt is not None and is_keyed_digest(row["input_digest"])\n                     else digest_obj(raw)) == row["input_digest"]', '        digest_ok = digest_obj(raw) == row["input_digest"]', "rederive: a keyed row's input is compared with its plain digest, so a keyed record whose inputs are its rows' reads as not matching"),
    Mutation('M146', 'dr/verify.py', '    if report.state("decisions") == "failed":\n        report.add("replay", "unknown"', '    if False:\n        report.add("replay", "unknown"', 'replay: a record whose account of its rows failed is replayed by that account, and replay reads established beside decisions failed'),
    # 10 December 2026, a policy set from outside this tree run through the Cedar emitter.
    Mutation('M147', 'emitters/cedar.py', '    return message if len(message) <= MESSAGE_LIMIT else "..." + message[-(MESSAGE_LIMIT - 3):]', '    return message[:MESSAGE_LIMIT]', "cedar: a long engine message keeps its start, which is the caller's entities repeated back, and the row loses the sentence that names the fault"),
    Mutation('M148', 'emitters/_cli.py', '    if reasons and all(r == NOT_EVALUATED for r in reasons):', '    if False:', 'emitters: a run in which the engine evaluated none of the requests prints the usual count and nothing else'),
    Mutation('M149', 'emitters/_cli.py', '    if Path(args.out).exists():', '    if False:', "emitters: writing to a folder that exists is a traceback and exit 1, which is not one of the producer's codes"),
    # 10 December 2026: a policy from a record ended the reader's process. The Cedar engine is called in a child.
    Mutation('M150', 'dr/child.py', '        if stopped:\n            self.close()\n            raise EngineTimeout(', '        if False:\n            self.close()\n            raise EngineTimeout(', 'child: an engine stopped at the limit is reported as having ended, and the limit is not named'),
    Mutation('M151', 'dr/child.py', '        if not answer.endswith("\\n"):', '        if False:', 'child: an engine that ended without answering is reported as having said something that is not an answer, and how it ended is lost'),
    Mutation('M152', 'dr/child.py', '    sys.stdout = sys.stderr\n', '    pass\n', 'child: what a handler prints goes down the pipe the answers go down'),
    Mutation('M153', 'dr/child.py', '        timer.start()\n', '        pass\n', 'child: an engine that does not answer is waited on without limit'),
    Mutation('M154', 'emitters/cedar.py', '        except EngineRaised as exc:  # the engine refused the request outright', '        except Exception as exc:  # the engine refused the request outright', 'cedar: an engine that ended or did not answer is decided DENY request-invalid, and replay of a policy that ends the engine reads established or failed'),
    Mutation('M155', 'tools/rederive.py', '    except EngineRaised as exc:\n        return "DENY", "request-invalid", [], f"cedarpy-', '    except Exception as exc:\n        return "DENY", "request-invalid", [], f"cedarpy-', 'rederive: an engine that ended or did not answer is re-derived as DENY request-invalid and compared with the row'),
    Mutation('M156', 'emitters/_cli.py', '    except (EngineDied, EngineTimeout) as exc:\n        cli.refuse(f"the policy was not read by the engine', '    except ZeroDivisionError as exc:\n        cli.refuse(f"the policy was not read by the engine', 'emitters: an engine that ended on the policy is a traceback and exit 1'),
    Mutation('M157', 'emitters/_cli.py', '        except (EngineTimeout, EngineDied) as exc:\n            cli.refuse(f"input {n}:', '        except ZeroDivisionError as exc:\n            cli.refuse(f"input {n}:', 'emitters: an engine that ended on an input is a traceback and exit 1'),
    Mutation('M158', 'tools/corpus_coverage.py', '    except EngineRaised as exc:\n        raise ValueError(str(exc)) from exc', '    except ZeroDivisionError as exc:\n        raise ValueError(str(exc)) from exc', 'corpus_coverage: policy text the engine refuses is printed as a fault in the verifier'),
    # 12 December 2026, the hostile pass over the child: what the engine raises keeps its meaning through it.
    Mutation('M159', 'tools/rederive.py', '        except EngineRaised as exc:\n            raise ValueError(str(exc)) from exc', '        except ZeroDivisionError as exc:\n            raise ValueError(str(exc)) from exc', 'rederive: a corpus policy the engine cannot read is printed as a fault in the tool, exit 3, where the verifier says replay unknown of the same record'),
    Mutation('M160', 'tools/cedar_conformance.py', '                raised_kinds[f"{raised_as(e)}: {str(e)[:60]}"] += 1', '                raised_kinds[f"{type(e).__name__}: {str(e)[:60]}"] += 1', "cedar corpus count: what an engine raised is written as EngineRaised, the transport's name, and the engine's own type is lost from the figures"),
    Mutation('M161', 'tools/cedar_engine_drift.py', '"replay": ["raised", f"{raised_as(e)}: {str(e)[:60]}"]}', '"replay": ["raised", f"{type(e).__name__}: {str(e)[:60]}"]}', "cedar drift: the first difference names EngineRaised where the committed evidence names the engine's own exception"),
    # 12 December 2026: an annotation stands for the policy that carries it.
    Mutation('M162', 'tools/rederive.py', '                pairs.append((ann, name))', '                pairs.append((ann, f"policy{len(pairs)}"))', 'rederive: an @id annotation is paired with a position by counting annotations, so with an unannotated policy first a reason naming a policy that did not determine the decision is counted as naming and the tool exits 0'),
    Mutation('M163', 'tools/rederive.py', '    if len(set(ids)) != len(ids) or set(ids) & names:', '    if False:', 'rederive: an annotation two policies carry, or one that is itself a position, is paired with a policy, and a reason that could mean either policy is counted as naming'),
    Mutation('M164', 'tools/rederive.py', '    if sorted(name_of.get(x, x) for x in a) == sorted(name_of.get(x, x) for x in b):', '    if True:', "rederive: any reason with the same number of names as the engine's is counted as naming"),
    Mutation("M107", "examples/acceptance/forge.py", '    write_named(run, name, "".join(json.dumps(r, sort_keys=True) + "\\n" for r in rows))', '    (Path(run) / name).write_text("".join(json.dumps(r, sort_keys=True) + "\\n" for r in rows))', "forge: a row is flipped with a path method, so a record whose ledger is a link to a file elsewhere has that file rewritten and the tool reports success, measured at exit 0 on 28 November 2026"),
    Mutation("M98", "dr/verify.py", "            except SUPPLIED_FILE_FAULTS as exc:\n                # NotAFileOfItsOwn and the rest are ValueErrors", "            except SUPPLIED_FILE_FAULTS as exc:\n                continue  # noqa\n                # NotAFileOfItsOwn and the rest are ValueErrors", "verify: supplied conformance evidence that cannot be read is passed over and the line then says it was not supplied, so one mistyped path moves a record from NOT ESTABLISHED at exit 1 to ESTABLISHED at exit 0"),
    Mutation("M99", "dr/verify.py", "        if wrong_digest:", "        if False:", "verify: supplied evidence carrying another digest falls back to the producer's claim, so a reader handed the wrong result is told the version was accepted on the producer's word"),
    Mutation("M96", "dr/verify.py", "        _not_judged(report, f\"this reader declined to read {RECORD_FILE}: {exc}\")\n        return report", "        raise", "verify: a file this reader declined to read escapes to the command's guard and exits 3, so the reader's own budget is reported as a fault that denies a verdict on the whole run"),
    Mutation("M97", "dr/verify.py", "                raise VerifierFault(\n                    f\"_prior_row_references returned {state!r}, which is not one of \"", "                report.add(\"stream\", \"failed\", detail)\n                _unused = (\n                    f\"_prior_row_references returned {state!r}, which is not one of \"", "verify: a state a helper of ours returns that nobody planned for is reported as the record's defect instead of this verifier's fault, so exit 2 says the record failed a check that was never run"),
    Mutation("M95", "dr/canonical.py", "        raise TypeError(\n            f\"reading {path!s} needs a choice", "        return read_argument(path, limit)  # noqa\n        raise TypeError(\n            f\"reading {path!s} needs a choice", "canonical: a read with no root and no argument=True falls back to following links instead of refusing, so a site added later reads without containment and nothing says so"),
    Mutation("M94", "dr/canonical.py", "class LedgerTooLarge(ReaderDeclined):", "class LedgerTooLarge(ValueError):", "canonical: a reader's own limit is a ValueError again, so a caller catching one as the document's defect reports its own budget as the record failing a check it was never given"),
    Mutation("M91", "tools/record_files.py", '        raise NotTheRecords(f"record.json is not the record\'s to read: {type(exc).__name__}: {exc}")', '        raise exc', "record_files: an unparseable record.json is announced as a fault in the verifier rather than as the record's own defect"),
]


def apply(m: Mutation, root: Path | None = None) -> str:
    path = (root or ROOT) / m.file
    src = path.read_text(encoding="utf-8")
    if src.count(m.old) != 1:
        raise SystemExit(f"{m.id}: the mutation target occurs {src.count(m.old)} times in {m.file}, expected exactly 1")
    path.write_text(src.replace(m.old, m.new), encoding="utf-8")
    return src


def _clear_bytecode(root: Path | None = None) -> None:
    """A mutation that keeps a file's size and lands in the same second as the
    restore leaves a stale .pyc that Python trusts (it checks mtime and size):
    M12 swaps `extra` for `False`, five characters for five, and the restored
    source would run under the mutated bytecode. So no bytecode is written and
    any that exists is removed before every run."""
    for cache in (root or ROOT).rglob("__pycache__"):
        for f in cache.glob("*.pyc"):
            f.unlink()


def run_suite(skips: list | None = None, root: Path | None = None, tmpdir: Path | None = None) -> tuple[int, int, List[str]]:
    root = root or ROOT
    _clear_bytecode(root)
    env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
    if tmpdir is not None:
        env["TMPDIR"] = str(tmpdir)
    proc = subprocess.run([sys.executable, "-B", "-m", "pytest", "-q", "-rfEs", "-p", "no:cacheprovider", "--no-header",
                           *[f"--ignore={f}" for f in LEFT_OUT]], cwd=root, capture_output=True, text=True, env=env)
    out = proc.stdout
    failed = re.findall(r"^FAILED (\S+)", out, re.M)
    errors = re.findall(r"^ERROR (\S+)", out, re.M)
    m = re.search(r"(\d+) passed", out)
    # pytest exits 0 when every test passed and 1 when some failed; any other
    # code (2 interrupted or a collection error, 3 an internal error, 4 usage,
    # 5 nothing collected) means the suite did not run, and so does an ERROR
    # line or a summary with no count of passes. That is not a measurement:
    # read as "0 failed" it would pass a baseline that ran no test, or report
    # a mutation that broke an import as uncaught, or as caught, by nothing.
    if proc.returncode not in (0, 1) or errors or m is None:
        tail = "\n".join(out.strip().splitlines()[-15:])
        raise SystemExit(f"the suite did not run to a result (pytest exit {proc.returncode}, "
                         f"{len(errors)} ERROR line(s)); nothing was measured:\n{tail}")
    passed = int(m.group(1))
    if skips is not None:
        # "SKIPPED [n] path:line: reason", one line per distinct reason
        skips.extend((int(n), where.split(":", 1)[0], why.strip())
                     for n, where, why in re.findall(r"^SKIPPED \[(\d+)\] (\S+?): (.*)$", out, re.M))
    return passed, len(failed), failed


# Left out of every run, because under a mutation each always fails: the first
# checks that every mutation's target exists, the second that this table was
# generated over the code and tests in hand.
LEFT_OUT = ("tests/test_every_mutation_still_applies.py", "tests/test_the_mutation_table_is_its_generators.py")
MEASURED = ("dr/", "emitters/", "tools/", "tests/")
TABLE = "tests/MUTATIONS.md"


def is_control(breaks: str) -> bool:
    return "(control)" in breaks


def measured_files() -> List[str]:
    """The code and tests a run executes: every tracked file under MEASURED but
    this table."""
    files = subprocess.run(["git", "ls-files", *MEASURED], cwd=ROOT, capture_output=True, text=True, check=True).stdout.split()
    return sorted(f for f in files if f != TABLE)


def measured_digest() -> str:
    """sha256 over one line per measured file, "<sha256 of the file>  <path>",
    sorted by path. `python3 tools/mutate.py --digest` prints it."""
    import hashlib
    lines = "".join(f"{hashlib.sha256((ROOT / f).read_bytes()).hexdigest()}  {f}\n" for f in measured_files())
    return "sha256:" + hashlib.sha256(lines.encode("utf-8")).hexdigest()


def count_left_out() -> int:
    out = subprocess.run([sys.executable, "-m", "pytest", "--collect-only", "-q", "-p", "no:cacheprovider", *LEFT_OUT],
                         cwd=ROOT, capture_output=True, text=True).stdout
    return sum(1 for l in out.splitlines() if "::" in l)


def head(digest: str, passed: int, skipped: int, left_out: int, skips: list) -> List[str]:
    return [
        "# Mutation evidence",
        "",
        f"Generated by `tools/mutate.py` over the code and tests whose digest is `{digest}`",
        "(`python3 tools/mutate.py --digest` prints it for the tree in hand; a test fails when they differ).",
        f"Baseline: {passed} tests pass, 0 fail, {skipped} skipped, with "
        + " and ".join(f"`{f}`" for f in LEFT_OUT) + f" ({left_out} tests)",
        "left out of every run, because under a mutation each always fails. `pytest -q` over the same tree,",
        f"with the same skips, therefore reports {passed + left_out} passed.",
        "Each row applies one source mutation, runs the suite, and records what pytest reported.",
        "A mutation with zero failing tests is a behaviour the suite does not hold; it is listed, not hidden.",
        "The exception is a control, marked (control): a rewrite that changes no behaviour, for which zero",
        "failing tests is the correct result. It shows the harness does not report a catch where there is",
        "nothing to catch.",
        "",
        "A skipped test holds nothing in this run, so a mutation only a skipped test would catch counts here",
        "as fewer failures, or as uncaught. The skips, as pytest reported them:",
        "",
        *[f"- {n} in `{where}`: {why}" for n, where, why in sorted(skips, key=lambda x: x[1])],
        *(["- none"] if not skips else []),
        "",
        "| id | file | behaviour broken | tests failing | first three |",
        "|---|---|---|---:|---|",
    ]


def foot(results: list) -> List[str]:
    """results: (id, tests failing, is a control) per mutation."""
    real = [(i, n) for i, n, c in results if not c]
    controls = [(i, n) for i, n, c in results if c]
    caught = [i for i, n in real if n > 0]
    uncaught = [i for i, n in real if n == 0]
    quiet = [i for i, n in controls if n == 0]
    loud = [i for i, n in controls if n > 0]
    line = (f"Mutations applied: {len(results)}. {len(caught)} of {len(real)} caught, "
            f"{len(uncaught)} uncaught" + (f" ({', '.join(uncaught)})" if uncaught else "") + ". "
            f"{len(controls)} control" + ("" if len(controls) == 1 else "s") + ": "
            f"{len(quiet)} unchanged, as a control must be" + (f" ({', '.join(quiet)})" if quiet else ""))
    if loud:
        line += f"; {len(loud)} failed tests, which is a fault in the harness ({', '.join(loud)})"
    return ["", line + ".", ""]


def copy_of_the_tree() -> Path:
    """The working tree as it stands, history and untracked files included, in a
    folder of its own. The suite is run there as it would be here: some tests
    read the history, and some read files a build step leaves untracked."""
    work = Path(tempfile.mkdtemp(prefix="mutate-")) / "tree"
    shutil.copytree(ROOT, work, symlinks=True)
    return work


def files_of(work: Path) -> dict:
    """Every file of a copy of the tree but its history and bytecode, each with
    the sha256 of its bytes. A link is recorded by where it points and anything
    that is not a file by its kind, unopened: a pipe a test left there would
    not return from an open."""
    import hashlib
    import stat
    state = {}
    for folder, dirs, files in os.walk(work):
        for name in [d for d in dirs if os.path.islink(os.path.join(folder, d))] + files:
            path = os.path.join(folder, name)
            mode = os.lstat(path).st_mode
            if stat.S_ISREG(mode):
                with open(path, "rb") as f:
                    state[os.path.relpath(path, work)] = hashlib.sha256(f.read()).hexdigest()
            elif stat.S_ISLNK(mode):
                state[os.path.relpath(path, work)] = "link to " + os.readlink(path)
            else:
                state[os.path.relpath(path, work)] = f"not a file ({stat.S_IFMT(mode):o})"
        dirs[:] = [d for d in dirs if d not in (".git", "__pycache__", ".pytest_cache")
                   and not os.path.islink(os.path.join(folder, d))]
    return state


def run_shard(shard: List[Mutation], verbose: bool = False) -> list:
    """One worker's rows, in its own copy of the tree. A worker mutates, runs and
    restores only inside that copy, so workers cannot see each other's mutation
    and none of them touches the tree in hand. Returns (mutation, passed,
    failures, failed) per row.

    A row is measured over the tree as it was copied. Putting the mutated file
    back does not make that so: a test can write into the tree when the code it
    guards is broken, and the file it wrote is there for the worker's next row.
    Measured on 30 November 2026: with the engine-name check of either drift
    tool removed, a test rewrote that tool's committed results under examples/,
    and with that file left as it was the unmutated suite had two failures for
    one tool and three for the other. Every later row on that worker would have
    carried them, and a row nothing catches would have read as caught. So the
    copy's files are compared after every row, and a copy that is not as it
    was copied is thrown away."""
    out = []
    work = None
    try:
        for m in shard:
            if work is None:
                work = copy_of_the_tree()
                # pytest takes its temp root from TMPDIR, and part of allocating
                # one is removing the older ones under it. Two workers sharing a
                # TMPDIR therefore delete each other's temp directories mid-run,
                # which is a failure in the suite and not in the mutation. One
                # per copy, beside its tree.
                tmp = work.parent / "tmp"
                tmp.mkdir(exist_ok=True)
                as_copied = files_of(work)
            original = apply(m, root=work)
            try:
                passed, nfailed, failed = run_suite(root=work, tmpdir=tmp)
            finally:
                (work / m.file).write_text(original, encoding="utf-8")
            out.append((m, passed, nfailed, failed))
            print(f"{m.id} {m.file}: {nfailed} failed  ({m.breaks})", flush=True)
            if verbose:
                for f in failed:
                    print("   ", f, flush=True)
            now = files_of(work)
            left = sorted(f for f in set(as_copied) | set(now) if as_copied.get(f) != now.get(f))
            if left:
                more = f" and {len(left) - 5} more" if len(left) > 5 else ""
                print(f"{m.id}: its run left the copy of the tree changed ({', '.join(left[:5])}{more}); "
                      "that copy is thrown away and the next row is measured in a new one", flush=True)
                shutil.rmtree(work.parent, ignore_errors=True)
                work = None
    finally:
        # Left behind by a terminate signal, which runs no `finally`. That is a
        # folder in the temporary area, and the tree is as it was.
        if work is not None:
            shutil.rmtree(work.parent, ignore_errors=True)
    return out


def write_table(digest: str, baseline_passed: int, skips: list, rows: list) -> list:
    """Write tests/MUTATIONS.md from (mutation, passed, failures, failed) rows, in
    the order given. Returns the ids of the mutations no test caught."""
    left_out = count_left_out()
    lines = head(digest, baseline_passed, sum(n for n, _, _ in skips), left_out, skips)
    for m, passed, nfailed, failed in rows:
        first = "; ".join(f.split("::", 1)[1] for f in failed[:3]) if failed else "—"
        lines.append(f"| {m.id} | `{m.file}` | {m.breaks} | {nfailed} | {first} |")
    uncaught = [m.id for m, _, n, _ in rows if n == 0 and not is_control(m.breaks)]
    lines += foot([(m.id, n, is_control(m.breaks)) for m, _, n, _ in rows])
    (ROOT / "tests" / "MUTATIONS.md").write_text("\n".join(lines), encoding="utf-8")
    return uncaught


def shard_of(spec: str) -> tuple:
    """The two numbers of a shard, written K/N, with 1 <= K <= N."""
    m = re.fullmatch(r"(\d+)/(\d+)", spec or "")
    if not m or not 1 <= int(m.group(1)) <= int(m.group(2)):
        raise SystemExit(f"--shard takes K/N with 1 <= K <= N, not {spec!r}")
    return int(m.group(1)), int(m.group(2))


def assemble(folder: Path) -> int:
    """The table, from the results the shards wrote.

    It is published evidence put together from parts, so every way the parts
    could fail to be one run's worth is refused by name: results of another
    tree, of two environments, a shard missing or given twice, a row missing,
    twice, or not one this tree declares. Nothing is written unless all hold.
    """
    files = sorted(folder.rglob("*.json"))
    if not files:
        raise SystemExit(f"{folder} holds no shard results; nothing was written")
    parts = [(f, json.loads(f.read_text(encoding="utf-8"))) for f in files]
    digest = measured_digest()
    other = [f.name for f, d in parts if d.get("digest") != digest]
    if other:
        raise SystemExit(f"these results are of a tree that is not the one in hand ({digest}): {other}; nothing was written")
    counts = {d["shard"][1] for _, d in parts}
    if len(counts) != 1:
        raise SystemExit(f"the results are shards of different splits ({sorted(counts)}); nothing was written")
    n = counts.pop()
    have = sorted(d["shard"][0] for _, d in parts)
    if have != list(range(1, n + 1)):
        raise SystemExit(f"a split of {n} needs shards 1 to {n} once each, and these are {have}; nothing was written")
    baselines = {json.dumps(d["baseline"], sort_keys=True) for _, d in parts}
    if len(baselines) != 1:
        raise SystemExit("the shards did not measure one environment: their unmutated runs passed or skipped "
                         "different tests, so their rows are not rows of one table; nothing was written")
    by_id = {}
    for f, d in parts:
        for row in d["rows"]:
            if row["id"] in by_id:
                raise SystemExit(f"{row['id']} is in two shards' results; nothing was written")
            by_id[row["id"]] = row
    declared = [m.id for m in MUTATIONS]
    if sorted(by_id) != sorted(declared):
        missing = [i for i in declared if i not in by_id]
        unknown = [i for i in by_id if i not in declared]
        raise SystemExit(f"the results do not hold every row once: missing {missing}, not declared here {unknown}; nothing was written")
    baseline = parts[0][1]["baseline"]
    skips = [tuple(x) for x in baseline["skips"]]
    rows = [(m, by_id[m.id]["passed"], by_id[m.id]["failed"], by_id[m.id]["tests"]) for m in MUTATIONS]
    uncaught = write_table(digest, baseline["passed"], skips, rows)
    print(f"wrote tests/MUTATIONS.md from {n} shards; uncaught: {uncaught}")
    return 0


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--only", default=None)
    ap.add_argument("--jobs", type=int, default=1,
                    help="run the rows across this many workers, each in its own copy of the tree")
    ap.add_argument("--digest", action="store_true", help="print the digest of the code and tests in hand, and exit")
    ap.add_argument("--shard", default=None, metavar="K/N",
                    help="run only every Nth row starting from the Kth, and write what was measured to --results instead of the table")
    ap.add_argument("--results", default=None, help="with --shard: the file to write this shard's results to")
    ap.add_argument("--assemble", default=None, metavar="FOLDER",
                    help="write the table from the results every shard of one split wrote, and run nothing")
    args = ap.parse_args()
    if args.digest:
        print(measured_digest())
        return 0
    if args.assemble:
        return assemble(Path(args.assemble))
    if bool(args.shard) != bool(args.results) or (args.shard and args.only):
        raise SystemExit("--shard and --results go together, and not with --only")
    selected = [m for m in MUTATIONS if args.only is None or m.id == args.only]
    if args.shard:
        k, n = shard_of(args.shard)
        # Round robin for the reason the workers below are: the rows are declared
        # in the order they were written, not by cost.
        selected = MUTATIONS[k - 1::n]

    digest = measured_digest()  # of the tree, which no mutation touches

    # The baseline, and the skips the table states, come from one unmutated run
    # in a copy of its own, so that every worker's shard is independent of it.
    base = copy_of_the_tree()
    try:
        skips: list = []
        baseline_passed, baseline_failed, _ = run_suite(skips, root=base)
    finally:
        shutil.rmtree(base.parent, ignore_errors=True)
    if baseline_failed:
        raise SystemExit(f"the unmutated suite has {baseline_failed} failures; fix those first")

    jobs = max(1, args.jobs)
    if jobs == 1 or len(selected) < 2:
        rows = run_shard(selected, verbose=bool(args.only))
    else:
        # Round robin rather than contiguous blocks: the rows are declared in
        # the order they were written, not by cost, so contiguous blocks put a
        # run of slow rows on one worker and leave the others idle.
        shards = [sh for sh in (selected[i::jobs] for i in range(jobs)) if sh]
        with concurrent.futures.ThreadPoolExecutor(max_workers=len(shards)) as pool:
            done = list(pool.map(lambda sh: run_shard(sh, verbose=bool(args.only)), shards))
        collected = {row[0].id: row for shard_rows in done for row in shard_rows}
        missing = [m.id for m in selected if m.id not in collected]
        if missing:
            raise SystemExit(f"workers returned no result for {missing}; nothing was written")
        rows = [collected[m.id] for m in selected]

    if args.only:
        return 0
    if measured_digest() != digest:
        raise SystemExit("the code or tests changed while the mutations ran, so these results are of a tree that is "
                         "no longer the one in hand; tests/MUTATIONS.md was not written. Run it again.")

    if args.shard:
        Path(args.results).write_text(json.dumps({
            "digest": digest, "shard": [k, n],
            "baseline": {"passed": baseline_passed, "skips": [list(x) for x in skips]},
            "rows": [{"id": m.id, "passed": passed, "failed": nfailed, "tests": failed} for m, passed, nfailed, failed in rows],
        }, indent=1, sort_keys=True) + "\n", encoding="utf-8")
        print(f"wrote {args.results}: shard {k} of {n}, {len(rows)} rows; the table is written by --assemble")
        return 0

    uncaught = write_table(digest, baseline_passed, skips, rows)
    print(f"wrote tests/MUTATIONS.md; uncaught: {uncaught}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
