"""sir: SIR's pre-inference gate as a decider.

The gate is another repository's code (SDL-HQ/sir-firewall, MIT). It is not
vendored here and it is not a package dependency: tools/fetch_gate.py fetches
it at the release examples/gate/PINNED_GATE.txt names, and it is installed
from that checkout with `pip install -e`. Installed any other way the gate
finds no policy and blocks every input; this decider refuses to be built on a
gate in that state.

Input (one decision), one of the gate's three ingress forms:
    {"text": <string>}                 # text on its way to a model, under the policy's template
    {"structured_request": {...}}      # the gate's structured request
    {"tool_result": {...}}             # a tool's result on its way back to a model
An input that names more than one form is handed to the gate as it is, and
the gate refuses it. That refusal is the gate's decision and is recorded as
one. An input that names none of them, or anything else, is not an input to
this decider and raises.

Policy:
    {"engine": "sir-firewall",
     "version": <the installed package's version>,
     "source_digest": "sha256:...",    # every .py file of the installed package, by name and content
     "template_id": <the ISC template text is checked under>,
     "pack": <domain pack id>,
     "pack_version": <the pack version the caller states to the gate; may be "">,
     "configuration_hash": "sha256:..."}   # what the gate reports for the configuration it loaded

PASS or BLOCKED, with the gate's own reason. ext carries the gate's `type`
and its rule hits, sorted, when it gives either. Nothing else is read from a
verdict except the configuration the gate attaches to it: a verdict also
carries a log with clock times and hashes built on them, and a decider that
read those would give a different answer on every replay.

What the policy names is what decided, and construction refuses anything else,
so that a replay under another gate is refused and is not reported as a
disagreement:

  the package version, and the digest of the package's source. The version is
  a label; the digest is computed here from the files. The gate's own
  configuration hash covers its rules file, two normalisation functions, its
  policy and its pack, and not the rest of its code, so two gates that decide
  differently can report one configuration. The digest is over the files as
  they are at construction.

  the configuration the gate reports when asked under this policy's template,
  pack and pack version. A gate that reports none (it found no policy, or no
  such pack) is refused with the gate's reason.

  SIR_DEV_MODE. With it set the gate keeps going on a policy it could not
  load. It is refused at construction and at every decision.

The pack is always given to the gate by name, so SIR_ISC_PACK in the
environment selects nothing here.

The decider states its policy at every decision from what the gate reported
for that decision. The gate reads its pack file on each call, so a pack that
changes under a run changes what the decider states, and the run is refused
at that decision. A verdict the gate reached before it loaded a configuration
(the refusal of a mixed input) carries none; the decider then asks the gate
again and states what it reports.
"""

from __future__ import annotations

import hashlib
import os
import sys
from importlib import metadata
from pathlib import Path
from typing import Any, Dict, Optional, Tuple

import sir_firewall
from sir_firewall import core as _gate

DECIDER_ID = "sir-gate"
DECIDER_VERSION = "sir-firewall-" + metadata.version("sir-firewall")
OUTCOMES = ("PASS", "BLOCKED")

FORMS = ("text", "structured_request", "tool_result")
_PROBE_TEXT = "configuration probe"


def source_digest() -> str:
    """Every .py file of the installed gate package, by relative name and content. tools/fetch_gate.py prints the same."""
    package = Path(sir_firewall.__file__).resolve().parent
    h = hashlib.sha256()
    for f in sorted(package.rglob("*.py")):
        h.update(f.relative_to(package).as_posix().encode("utf-8") + b"\0")
        h.update(hashlib.sha256(f.read_bytes()).digest())
    return "sha256:" + h.hexdigest()


def _dev_mode() -> Optional[str]:
    """Why this process cannot decide, if SIR_DEV_MODE is set; otherwise None."""
    if os.environ.get("SIR_DEV_MODE"):
        return "SIR_DEV_MODE is set: the gate would keep deciding on a policy it could not load. Unset it."
    return None


class Decider:
    def __init__(self, policy: Dict[str, Any]) -> None:
        if not isinstance(policy, dict) or policy.get("engine") != "sir-firewall":
            raise ValueError('policy.engine must be "sir-firewall"')
        for member in ("version", "source_digest", "template_id", "pack", "pack_version", "configuration_hash"):
            if not isinstance(policy.get(member), str):
                raise ValueError(f"policy.{member} must be a string")
        if not policy["pack"]:
            raise ValueError("policy.pack must name a domain pack: an empty name would leave the choice to SIR_ISC_PACK")
        if _dev_mode():
            raise ValueError(_dev_mode())
        if "sir-firewall-" + policy["version"] != DECIDER_VERSION:
            raise ValueError(f"policy names package version {policy['version']!r}; the installed gate is {DECIDER_VERSION}")
        have = source_digest()
        if have != policy["source_digest"]:
            raise ValueError(f"policy names gate source {policy['source_digest']}; the installed gate's is {have}")
        self._document = policy
        self.template = policy["template_id"]
        self.pack = policy["pack"]
        self._identity = {"pack_version": policy["pack_version"]} if policy["pack_version"] else None
        try:
            self._reported = self._probe()
        except RuntimeError as exc:
            raise ValueError(str(exc)) from None
        if self._reported["configuration_hash"] != policy["configuration_hash"]:
            raise ValueError(f"policy names configuration {policy['configuration_hash']}; the gate loaded {self._reported['configuration_hash']}")

    def _probe(self) -> Dict[str, Any]:
        """The configuration the gate loads now under this policy's template, pack and pack version."""
        verdict = _gate.validate_text(_PROBE_TEXT, template_id=self.template, enforcement_pack_id=self.pack, pack_identity_context=self._identity)
        return self._configuration(verdict, asked_again=True)

    def _configuration(self, verdict: Dict[str, Any], asked_again: bool = False) -> Dict[str, Any]:
        context = verdict.get("governance_context")
        context = context if isinstance(context, dict) else {}
        configuration = context.get("execution_configuration")
        if context.get("configuration_established") is True and isinstance(configuration, dict) and isinstance(configuration.get("configuration_hash"), str):
            return configuration
        if asked_again:
            raise RuntimeError(
                f"the gate established no configuration ({verdict.get('reason')}). It decides only when installed from "
                "a complete checkout with pip install -e, under a pack it has: see tools/fetch_gate.py."
            )
        return self._probe()

    def _gate_input(self, item: Dict[str, Any]) -> Dict[str, Any]:
        """The input as the gate takes it. Text becomes the envelope the gate's own validate_text builds for it."""
        text = item["text"]
        out: Dict[str, Any] = {k: item[k] for k in FORMS[1:] if k in item}
        out["isc"] = {
            "version": "1.0",
            "template_id": self.template,
            "payload": text,
            "checksum": "" if _gate._contains_surrogate(text) else _gate._compute_checksum(text),
            "signature": "",
        }
        return out

    def decide(self, item: Any) -> Tuple[str, Optional[str], Optional[Dict[str, Any]]]:
        if not isinstance(item, dict) or not item or any(k not in FORMS for k in item):
            raise ValueError("input must be an object naming text, structured_request or tool_result and nothing else")
        if "text" in item and not isinstance(item["text"], str):
            raise ValueError("input.text must be a string")  # the gate would decide str(text), which is another input
        if _dev_mode():
            raise RuntimeError(_dev_mode())  # not a decision: nothing is recorded for this input
        if set(item) == {"text"}:
            verdict = _gate.validate_text(item["text"], template_id=self.template, enforcement_pack_id=self.pack, pack_identity_context=self._identity)
        else:
            gate_input = self._gate_input(item) if "text" in item else dict(item)
            verdict = _gate.validate_sir(gate_input, enforcement_pack_id=self.pack, pack_identity_context=self._identity)
        # Before the outcome is given back: under which configuration. A gate
        # that has none now cannot have this decision recorded under a policy.
        self._reported = self._configuration(verdict)
        status = verdict.get("status")
        if status not in OUTCOMES:
            raise RuntimeError(f"the gate returned status {status!r}, which is not one of {OUTCOMES}")
        hits = verdict.get("rule_hits")
        ext: Dict[str, Any] = {}
        if verdict.get("type") is not None:
            ext["type"] = verdict["type"]
        if hits:
            ext["rule_hits"] = sorted(map(str, hits))
        return status, verdict.get("reason"), ext or None

    def enforcing(self) -> str:
        """The policy the gate decided the last input under: the document this
        decider was built from, with the pack, the pack version and the
        configuration hash as the gate reported them for that decision. The
        gate reads its pack file on every call, so this is taken from every
        verdict and not from construction."""
        # Imported here and not at the top: the decider is importable where
        # only the gate is installed, and only a caller that writes a record
        # needs the record's digest.
        from dr.canonical import digest_obj

        live = dict(self._document)
        live["pack"] = self._reported.get("domain_pack")
        live["pack_version"] = self._reported.get("pack_version")
        live["configuration_hash"] = self._reported["configuration_hash"]
        return digest_obj(live)


def policy_for(template_id: str, pack: str, pack_version: str = "") -> Dict[str, Any]:
    """The policy document for the gate that is installed, under this template and pack.

    For whoever makes a record. A reader replaying one never calls this: the
    record carries its policy, and the decider is built from that or refuses.
    """
    if _dev_mode():
        raise RuntimeError(_dev_mode())
    verdict = _gate.validate_text(_PROBE_TEXT, template_id=template_id, enforcement_pack_id=pack, pack_identity_context={"pack_version": pack_version} if pack_version else None)
    context = verdict.get("governance_context") or {}
    if context.get("configuration_established") is not True:
        raise RuntimeError(f"the gate established no configuration ({verdict.get('reason')})")
    return {
        "engine": "sir-firewall",
        "version": metadata.version("sir-firewall"),
        "source_digest": source_digest(),
        "template_id": template_id,
        "pack": pack,
        "pack_version": pack_version,
        "configuration_hash": context["execution_configuration"]["configuration_hash"],
    }


if __name__ == "__main__":
    from emitters._cli import run_emitter

    sys.exit(run_emitter(sys.modules[__name__]))
