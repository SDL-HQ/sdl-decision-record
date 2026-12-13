# Seams

A **seam** is a place where two parties have to agree on what a value is and
can silently disagree. The format identifies an input by the digest of its
canonical bytes (SPEC §2). That only means something if every party reading
those bytes reads one value: the reader, the canonicaliser, the gate's command
line, the attester, replay and re-derivation, and any engine an input crosses
into. If two parties read two values under one digest, the chain, the
signature and the arrival can all establish over a decision that was made on a
different value from the one the record names.

This table takes the known classes of JSON interoperability trouble, a fixed
list, and records how each party here treats each class. A row is in one of
three states:

- **refused**: every party here refuses it, with its own reason, where the
  text is read;
- **pinned**: every party provably reads one value;
- **open**: neither of those, stated with why.

Each row has tests in `tests/test_seams.py`. The engines' own parsers (Cedar
through `cedarpy`, Go's `encoding/json` as OPA uses it, and OPA 1.21.3 itself)
are probed there too, where they are installed; CI has all three.

Rows 10 and 11 are not classes of JSON text. They are the same kind of gap one
step along: places where what a row says and what a reader re-decides can
differ without either noticing, or where two readers answer differently about
one row. They are in the table because this is where a reader looks for what
the format does not tie down.

| # | class | example | here | an engine reading the text itself | state |
|---|---|---|---|---|---|
| 1 | duplicate member names | `{"a": 1, "a": 2}` | refused by the reader, the gate's command line and `Attester.arrive_text` | Go keeps the last; other parsers keep the first or refuse | **refused** |
| 2 | numeric overflow | `1e400`, a 400-digit integer | refused by the reader, the gate's command line and the attester | Go as `float64` refuses `1e400`; Go with `UseNumber`, as OPA reads, keeps it | **refused** |
| 3 | integers past ±(2^53 − 1) | `9007199254740993` | a document may carry one, rendered as RFC 8785 renders it; as an input, refused by the gate, the attester and replay | OPA and Cedar keep it exactly; its canonical bytes also stand for 9007199254740992 | **refused as an input** |
| 4 | negative zero | `-0`, `-0.0`, `-0e0` | canonical bytes `0`; decided, signed and replayed as the integer 0 | Cedar refuses `-0.0` as a float and decides the canonical 0; OPA: `-0.0 == 0` | **pinned** |
| 5 | Unicode normalisation | `Zürich` precomposed vs decomposed | no party normalises: two forms, two canonical byte strings, two digests, retained as received | Cedar and OPA compare code points | **pinned** |
| 6 | byte-order mark | `EF BB BF` before a document | refused by the reader, the gate's command line and the attester, as text or as bytes: bytes are decoded as UTF-8 only | Go refuses | **refused** |
| 7 | trailing content | `{"a": 1} {"b": 2}`, `{"a": 1}x` | refused; trailing JSON whitespace is whitespace | Go's `Unmarshal` refuses; a streaming `Decoder` reads the first document and stops | **refused** |
| 8 | number spellings | `100`, `1E2`, `100.0`, `1.0e2`, `10000e-2` | one value, one digest, one decision. A spelling of a number its canonical bytes do not spell (`1.00000000000000001`, `1e-400`, `0.30000000000000001`) is refused as an input. Spellings outside the grammar (`01`, `+1`, `.5`, `1.`, `0x10`) are refused by every reader | OPA keeps every digit: `1.00000000000000001 == 1` is false there, and its digest is the digest of `1` | **pinned**; excess precision **refused as an input** |
| 9 | escaped vs literal characters | `"r"` vs `"r"`; U+2028, U+2029, U+0085 inside a string; CR between tokens | an escape and its character are one value. A line of JSON Lines ends at LF and nowhere else, read from bytes, so a character that may stand unescaped in a string never ends a line | Go's line scanner splits on LF | **pinned** |
| 10 | what a row says beyond its outcome and reason | `ext` on a REDACT row: `{"redacted": ["author_email"]}`, or `{"redacted": []}` | `ext` is inside the row hash, so it is the producer's and a change after signing fails the chain. Replay compares the outcome and the reason and does not compare `ext`. `ext.prior_row` and `ext.arrival` are the exceptions, checked by `dr.verify --prior` and `tools/verify_arrival.py` | not applicable: `ext` is the decider's own block, and no engine reads it | **open** |
| 11 | how a reason names its policies | `policy1+policy0` where the engine says `policy0+policy1`; `alpha` where the engine says `policy0` and that policy carries `@id("alpha")` | `dr.verify --replay` requires the row's reason to equal the decider's, character for character. `tools/rederive.py` treats the order of the names, and an `@id` annotation in place of a position, as naming: such a row is counted `reason unknown (vocabulary)`, not `reason differ`, and the tool's exit status stays 0 | `cedarpy` names a policy by its position in the policy text, `policy0` onward, whether or not it carries an `@id` | **open** |

## The rows, with what was wrong before

**1. Duplicate member names.** The reader already refused them. The gate's
command line did not: it read its inputs file with Python's own parser. It
decided `{"order_id": 1, "order_id": "x"}` as the string (DENY, `arg_type`), and
the record verified with exit 0. A party that keeps the first value reads an
integer that the gate allows. Every input path now uses the reader.

**2. Numeric overflow.** The reader already refused it. The gate's command
line crashed with a traceback (`NotCanonicalisable`), and now refuses with the
reader's reason.

**3. Integers past ±(2^53 − 1).** Unchanged. Recorded here because the
row is on the list.

**4. Negative zero.** RFC 8785 renders −0 as `0`, and `canonical_input` reads
`0` back as the integer 0, so every party decides 0. Cedar shows why this has
to happen before the engine is called: given the raw `-0.0` it refuses the
request, because Cedar has no floats, and given the canonical value it decides.

**5. Unicode normalisation.** Nothing here normalises, and nothing should.
RFC 8785 does not normalise, both engines compare code points, and the two
forms have different digests. A normalisation somewhere between two parties
therefore shows up as an arrival or replay that fails, never as equal digests
over different text. Whether a policy should treat the two forms as one city
is a question for the policy's author, not for the format.

**6, 7. Byte-order marks and trailing content.** Refused by every reader here.
Before, the gate's command line refused them with a traceback. The reader and
the attester's `arrive_text` also take bytes, and they once handed
bytes straight to Python's `json.loads`. That drops a leading BOM from bytes
and detects UTF-16 and UTF-32, so the attester given the bytes an input arrived
as signed what the gate, reading the same bytes as UTF-8, refuses. Bytes are
now decoded as UTF-8 and nothing else, so the BOM stays in the text and is
refused there.

**8. Number spellings.** Spellings of one value already were one input.
What was not: a spelling that denotes a different number from the one its
canonical bytes denote. `1.00000000000000001` was decided as the integer 1 and
allowed. Its digest is the digest of `1`, and OPA, reading the same text, keeps
every digit and decides a different number. This is the same class again, for
numbers with a fraction or an exponent. An input number is now refused unless
the decimal value it spells is the decimal value its canonical bytes spell
(`dr.canonical.loads_input`). Spellings of the same value, such as `1E2` and
`100.0`, still pass. A document may still carry such a number; its digest
covers the double, as RFC 8785 says.

**9. Escaped and literal characters, and what ends a line.** An escape and the
character it names are one value to every reader. The defect was the line.
RFC 8785 writes U+2028, U+2029 and U+0085 unescaped, and so does this format's
writer. Python's `str.splitlines` ends a line at all three, and four of the
format's readers used it. So an honest record whose input carried U+2028,
escaped or not when it arrived, failed `retained` and the verifier exited 2. The
ledger reader iterated the file in text mode, which ends a line at a lone CR,
and a CR between a row's tokens is JSON whitespace. Every reader now splits
JSON Lines on LF and on nothing else, from bytes (`dr.canonical.read_jsonl`).

**10. What a row says beyond its outcome and reason.** Nothing was wrong
before, and nothing a tool prints is wrong now: SPEC §3 says `ext` is opaque to
the verifier, and replay's line says it reproduced every outcome and reason.
What had not been said is what follows from that. Replay decides each retained
input again and compares two things with the row, the outcome and the reason.
The decider's `ext` is discarded. So whatever part of a decision a decider puts
in `ext` is signed by the producer and re-decided by no one.

One decider here puts part of a decision there. `classrouter` has three
outcomes, and its REDACT carries the fields to redact in `ext.redacted`. Under
fine reasons the reason names those fields too (`redact:author_email`), so the
list is re-decided through the reason. Under coarse reasons (SPEC §14) the
reason is `redact` and the list is in `ext` alone. A record whose REDACT rows
say `{"redacted": []}`, written and signed by a producer whose decider is
otherwise `classrouter`, verifies and replays as established. The same record
with the reason wrong instead fails replay at that row.

The row is open because the remedy is a change to the format and not to a
reader: a decider would have to declare which of its `ext` members are part of
the decision, and replay would compare those. Comparing all of `ext` is not
available. A decider's `ext` may hold an engine's message text, which differs
between releases of the engine, or state, and an emitter may withhold `ext`
altogether (SPEC §14). Until then, a reader who needs a condition of a decision
to be checked should look for it in the reason.

**11. How a reason names its policies.** A Cedar reason is the names of the
policies that determined the decision, joined with `+`. Two tools here compare
a row's reason with what an engine says, and they do not compare it the same
way.

`dr.verify --replay` runs the producer's decider and requires the reason to
equal the row's, character for character. `tools/rederive.py` drives the
engine itself and treats two differences as naming and not as disagreement:
the order of the names, and a policy named by its `@id` annotation where the
engine names it by position. A row that differs only in those ways is counted
under `reason unknown (vocabulary)`. It is not counted under `reason differ`.
The tool's exit status is decided by `outcome differ` and `reason differ`
alone, so it stays 0, the status for "the re-derivation agrees".

So the two tools can answer differently about one record. With two permits
that both apply, a row whose reason is `policy1+policy0` fails replay, exit 2,
and re-derives with exit 0. With a permit annotated `@id("alpha")`, a row whose
reason is `alpha` does the same.

Exit status 0 from `tools/rederive.py` says that every outcome re-derived and
that no reason was counted as differing. It does not say the reasons equal the
engine's, and it does not say replay passes. Outcome agreement, reason
equality and replay are three findings, and none of them stands in for
another. Read the `reason unknown (vocabulary)` count before the status.

The pairing of an annotation with a position is taken from the engine's own
reading of the policy text, so an annotation stands for the policy that
carries it and for no other. With an unannotated permit first and a second
policy annotated `@id("x")` that does not apply, a row whose reason is `x`
names a policy that did not determine the decision: it is counted `reason
differ` and the tool exits 1, as it does where every policy is annotated and
the wrong annotation is named. Where annotations cannot stand in for
positions, because two policies carry one annotation or an annotation is
itself a name the engine gives a policy, none is paired and any difference
but order is counted `reason differ`.

Before this tree the pairing was made by numbering the lines that begin
`@id(` from `policy0`. That is the engine's numbering only when every policy
is annotated. In the case above it paired `x` with `policy0`, counted the row
as vocabulary and exited 0. Replay failed that row then as it does now.

No emitter in this repository writes such a reason. Each writes the engine's
own names, sorted. A row like the ones above comes from a producer that is
not one of these emitters.

The row is open because the two tools differ here by design: one requires the
producer's spelling and the other allows for an engine's. `tools/rederive.py`
says in its own description that a difference of naming is reported as unknown
and not as failed. What had not been stated is what its exit status 0 leaves
unsaid.

## What this table does not cover

The list is fixed, and anything outside it goes to a second list. On that
second list, unprobed: numbers inside strings that an
engine parses (Cedar's `decimal`, durations and IP addresses); key ordering
and depth limits in engines; text that is not UTF-8 reaching an engine through
a path other than this format's readers; and any parser an integrator uses
before calling `Attester.arrive`. `arrive(obj)` takes a value someone else
parsed, and that parser is theirs. `arrive_text(text)` reads the bytes the way
the gate does.
