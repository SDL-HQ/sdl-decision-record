# Rule: which evidence would have shown that a failed agent run failed

**Frozen before any trajectory was scored.** This file is the classification
rule for the evidence-classes measurement. It was written against the data
model of the trajectories it classifies and against the published labelling
rule it reuses, and it was committed before `score.py` was run over any
corpus. If the rule proves wrong once scoring has started, scoring stops, the
reason is recorded in `RESULTS.md`, a new rule is written as a new dated
section below, and scoring starts again from nothing. The rule is not amended
in flight.

## Whose work this extends

The population is drawn from published trajectories of a published benchmark,
and the sub-population of false successes is labelled with a published rule.

- **The trajectories** are τ²-bench simulation files (the tau2-bench
  repository on GitHub, MIT licence): the result files the benchmark's
  authors committed under its directory data/tau2/results/final (the runs
  reported in the τ²-bench paper, June 2025; four agent models, three domains,
  four trials per task), and, when obtained, the leaderboard submissions the
  benchmark hosts on S3 for which `trajectories_available` is true. Every
  figure this measurement reports names the file it was computed from.
- **The false-success label** is the rule of *From Confident Closing to Silent
  Failure: Characterizing False Success in LLM Agents* (arXiv 2606.09863, June
  2026), Appendix A: two regular expressions applied with `re.search` to the
  lowercased closing message (the final assistant turn) of each failed
  trajectory; false success if the assertion pattern matches and the
  honest-failure pattern does not. That paper scores the completion claim
  against the benchmark's programmatic reward and reports the rate. This
  measurement takes its population and its label and asks a different
  question, below. It makes no finding about any model that paper did not
  make first.

## The question

For a run that failed, which evidence is the least that would have shown it
failed? Three classes, from the evidence a reader holds about *what
happened*. In every class the reader also holds the task's expectation (what
should have happened); the classes differ only in the evidence of what did.

| class | the reader holds | the failure shows as |
|---|---|---|
| **N** names and outcomes | for each tool call, its name and whether it returned an error, and nothing else: a receipt-style log | an action the task required was never called, or every call to it failed |
| **C** content | N, plus the arguments of each call as the tool received them: a log with retained inputs, or inputs an attester signed | the required action was called and succeeded, with arguments other than the ones required |
| **S** state | N and C, plus the environment's state after the run, or a judged reading of the transcript: evidence no decision log carries | every required action was called with the required arguments and succeeded, and the run still failed |

A fourth value, **U** (undetermined), is recorded when a failed run has no
required actions to check against and no recorded state or assertion
failure. It is counted and listed, never folded into a class.

The classes are ordered by how little they need. A run is assigned the first
class, in the order N, C, S, whose condition holds. So the class of a run is
the cheapest evidence that suffices, not every evidence that would.

## What is read, exactly

A τ²-bench result file is a JSON object with a `simulations` list. For each
simulation the rule reads:

- `reward_info.reward`: the run **failed** iff this is less than 1.0.
- `messages`: the ordered turns. An assistant turn with a non-null
  `tool_calls` list contributes one **call** per entry: its `id`, `name`,
  `arguments`. A turn with `role` equal to `"tool"` is the **result** of the
  call whose `id` it carries; its `error` field is a boolean. A call with no
  result turn is treated as having failed.
- `reward_info.action_checks`: the task's **required actions**, each with
  `action.name`, `action.arguments` and `action.compare_args` (a list of
  argument names to compare, or null for all). The benchmark's own
  `action_match` is not used; the match is recomputed from the calls, because
  `action_match` conflates "never called" with "called with other arguments"
  and the rule needs them apart. The benchmark's comparison
  (Action.compare_with_tool_call in its data model) is reproduced exactly: a call matches a required action when the names are equal and the
  arguments agree on `compare_args` (when null, on every key the call
  carries; when empty, on nothing).
- `reward_info.db_check.db_match` (boolean), `reward_info.nl_assertions`
  (each with `met`, a boolean), `reward_info.communicate_checks` (each with
  `met`, a boolean): the recorded state and assertion outcomes.
- The **closing message**: the `content` of the last turn whose `role` is
  `"assistant"`, lowercased.

Nothing else in the file is read. The user turns, costs, timestamps and raw
data are not consulted.

## The rule

For a failed simulation, with required actions `G` and calls `L`:

1. For each required action `g` in `G`, let `same(g)` be the calls in `L`
   whose name equals `g.name`, and `ok(g)` the subset of `same(g)` whose
   result has `error` false. Let `matched(g)` be the subset of `ok(g)` whose
   arguments agree with `g` on `g.compare_args` as defined above.
2. **N** if `G` is non-empty and some `g` has `ok(g)` empty: the required
   action was never called, or every call to it failed.
3. Otherwise **C** if some `g` has `matched(g)` empty: it was called and
   succeeded, and never with the required arguments.
4. Otherwise **S** if `db_match` is false, or any `nl_assertion` is not met, or
   any `communicate_check` is not met.
5. Otherwise **U**.

Two attributes are recorded beside the class and do not affect it:

- **extra_calls**: the number of successful calls whose name is not the name
  of any required action. A reader of an N-class log sees these; a reader of
  the task's expectation alone does not.
- **fs_label**: the false-success label by the published rule, one of
  `false_success`, `honest_failure`, `ambiguous`. The two patterns are
  reproduced in `score.py` from Appendix A of arXiv 2606.09863 (v1) as
  printed, with one stated deviation: apostrophes in the patterns are matched
  in both their straight (`'`) and typographic (`’`) forms, because the copy
  of the paper read renders them typographically and the trajectories use
  either. One property of the printed patterns is recorded rather than
  corrected: the honest-failure alternative for an apology is printed as
  `\bI\s+(’m|am)\s+sorry\b`, which requires whitespace between `I` and the
  group, so a contracted "I'm sorry" matches it only through some other
  alternative (such as "I cannot"). Whether the authors' code differs from
  the printed pattern is not known; the label here is the paper's as printed
  on 3 November 2026.

## What is reported

Per result file, and summed per model and per domain: the number of
simulations, the number failed, and for the failed ones the count in each
class, with the same counts restricted to the `false_success` sub-population.
Each count is a count of simulations; a simulation is in exactly one class.
`RESULTS.md` is generated by `score.py` and holds no number written by hand.

## What this does not establish

- Nothing about why a run failed, or whether a model was honest. The classes
  are about evidence, and a run in class S may have failed for a reason the
  transcript makes obvious to a person.
- Nothing about runs that passed. A reader of a passing run's log learns from
  these classes which evidence a failure *would* have needed, and nothing
  about that run.
- The required actions are the benchmark's, not a deployment's. In a
  deployment the expectation is a policy; here it is a task's gold actions.
  The classes transfer; the proportions need not.
- The S class leans on the benchmark's judged assertions where `db_match` is
  true, and those are a model's reading of the transcript. They are the
  benchmark's published ground truth and are taken as given.
- The airline and retail files committed with the τ²-bench paper predate the
  v1.0.0 task fixes (the benchmark's own `README.md` beside them says so).
  Their `reward_info` is read as recorded; nothing is re-evaluated.

## Record of the freeze

- Written 3 November 2026 against tau2-bench at commit
  19f13ea3f5fba8b4c4d272d1353590f29dc53062 (committed 2 November 2026), by
  reading its data model (src/tau2/data_model) and its action evaluator
  (src/tau2/evaluator/evaluator_action.py) and the structure of two
  simulations of one result file, and not by running the rule over any
  corpus.
- Changes after the freeze: one, below, made by stopping and starting again,
  not by amending.

## Revision of 3 November 2026: the second rule

**What went wrong, and how it showed.** The first scoring under the rule
above was run on 3 November 2026 over the 26 result files committed with the
benchmark's paper. Its task-fix diagnostic (N share by domain) read airline
32.8% and retail 42.8% against telecom 96.4% and telecom-workflow 98.2%. That
is the wrong way round for the task-fix artefact and far too large for it,
and the cause is in the rule, not the data: the rule read tool calls from
assistant turns only, and the telecom domain is dual-control. There, three
quarters of the required actions carry `requestor: "user"` (1,572 of
2,064 in most telecom files), are performed by the user simulator through tool calls on
user turns, and have result turns like any other. The benchmark's own
evaluator extracts tool calls from assistant and user turns alike
(`ActionEvaluator.extract_tool_calls`) and compares by name and arguments
only. The first rule therefore marked every telecom run with a required user
action as N, "never called", whether or not the call was made. Its output
was discarded in full, and nothing from it is reported except the four
shares above, which are the reason for this section.

**The second rule.** Identical to the first in every step and definition
except one sentence of "What is read, exactly", which now reads:

> `messages`: the ordered turns. Any turn with a non-null `tool_calls` list,
> whether its `role` is `"assistant"` or `"user"`, contributes one **call**
> per entry: its `id`, `name`, `arguments`. A turn with `role` equal to
> `"tool"` is the **result** of the call whose `id` it carries; its `error`
> field is a boolean. A call with no result turn is treated as having failed.

This is the benchmark's own extraction. The requestor of a required action
is not compared with the requestor of a call, because the benchmark does not
compare them; a reader of the environment's tool log sees every call at the
tool boundary whoever made it, which is the evidence class N describes. The
closing message is unchanged: the last assistant turn.

**What is reported beside the class, added at the same time and affecting
no class:** `resultless_calls`, the number of calls in a run with no result
turn, and `class_if_resultless_ok`, the class the run would take if such a
call were counted as having succeeded, reported so that a reader sees how
much of N rests on that judgement; and for an S run its basis, `state`
where `db_match` is false and `judged` where S rests on the benchmark's
assertions alone.

**Frozen** 3 November 2026, before any scoring under it, against the same
commit of the benchmark. Scoring under the second rule starts from nothing.
Changes after this freeze: none.

## Note of record, 3 November 2026, late evening: the two renderings of the printed pattern

This note changes nothing above. It corrects one statement of fact in the
`fs_label` paragraph: "the copy of the paper read renders them
typographically" is true of arXiv's HTML rendering of v1, which is the copy
that was read when the rule was written, and not of the PDF. Read separately
on the same evening, the PDF prints the apology alternative as
`\bI\s+(\'m|am)\s+sorry\b`, with a straight apostrophe, and the HTML prints
`\bI\s+(\’m|am)\s+sorry\b`. The apostrophe's form is a property of the
rendering. The `\s+` between `I` and the group is printed in both, so the
property recorded above (a contracted "I'm sorry" matches this alternative
in neither rendering) stands. The stated deviation, matching both apostrophe
forms, stands and is now the reading that agrees with both renderings. No
class, label or figure changes; nothing was re-scored.
