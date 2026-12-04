# SPDX-License-Identifier: Apache-2.0
# © 2026 SZL Holdings · Stephen P. Lutar · ORCID 0009-0001-0110-4173
"""Portability chain over recorded GovernedGate verdicts (FA4/TK lane).

Doctrine:
- FAIL-CLOSED. Every structural doubt is a typed ChainError with a stable
  code; nothing is waived.
- PARITY IS COMPUTED, NEVER ASSERTED. A record carries no verdict parameter:
  the recorded verdict is produced by running the kernel itself (GovernedGate
  + UnifiedReceiptChain), and every verification re-runs the kernel and
  compares canonical bytes. Any honest BLOCK/ALLOW verdict is valid recorded
  evidence; reproducing the same verdict is a parity PASS. No fake green.
- PROBE-FREE VERIFICATION. verify_receipts re-runs the kernel in-package.
  No network, no clock, no environment probes gate the verdict. The chain is
  sealed with an honest UNSIGNED_HONEST signature: this module never signs
  anything, and signature material other than UNSIGNED_HONEST fails closed.
- RUN-RELATIVE PATHS. Artifact paths are run-relative POSIX paths. Windows
  backslashes are normalized to "/", drive prefixes and absolute paths are
  refused, traversal components are refused. No Windows path ever enters
  canonical bytes.
- HONESTY BOUNDARY (inherited from the kernel): BLOCKED is honest refusal,
  never a fabricated output; HARD security DENY dominates and the advisory
  Lambda gate can only tighten ALLOW->BLOCK (Conjecture 1, open, untouched).
  A parity-PASS receipt is NOT proof of trust, admission, or promotion:
  production_admission stays NOT_EVALUATED by construction.
- wall_ms timings are REPORTED, never gating. Pure stdlib; torch optional
  and never imported here.
"""

from __future__ import annotations

import hashlib
import json
import os
import time

from ._chain import UnifiedReceiptChain
from ._gate import DOMINANT_ADVISORY, DOMINANT_HARD, GovernedGate, deny_by_default
from ._rules import allow_if_capability, deny_if_action_in, deny_if_flag

__all__ = [
    "CHAIN_KIND",
    "ChainError",
    "GENESIS",
    "LABELS_HONESTY",
    "LAMBDA_STATUS",
    "PRODUCTION_ADMISSION",
    "UNSIGNED_HONEST",
    "build_chain",
    "build_synth_rundir",
    "make_record",
    "normalize_relpath",
    "probe_engines",
    "probe_machine",
    "record_id",
    "replay_record",
    "strict_load",
    "synth_fixture_set",
    "verify_receipts",
]

CHAIN_KIND = "szl-blocked/portability-chain/v1"
GENESIS = "0" * 64
UNSIGNED_HONEST = "UNSIGNED_HONEST"
PRODUCTION_ADMISSION = "NOT_EVALUATED"
LAMBDA_STATUS = "Conjecture 1 (open) — advisory only, NOT proven trust"

SYNTH_SPEC_FLAGS = (
    "hard_deny",
    "deny_default",
    "advisory_veto",
    "allow_clean",
    "zero_axis",
    "no_axes",
    "multi_run",
)
SCENARIO_KEYS = ("request", "rules", "lambda_threshold", "gov_axes", "gov_weights")
RULES_KEYS = ("allow_capabilities", "deny_actions", "deny_flags")

LABELS_HONESTY = {
    "labels": {
        "recorded_verdict": "kernel-computed, embedded verbatim, never a parameter",
        "parity": "recomputed by re-running the kernel on every verify",
        "inputs": "sha256 over strict canonical record bytes, keyed by run-relative POSIX path",
        "self_hash": "sha256 over canonical chain bytes with self_hash blanked",
        "signature": "UNSIGNED_HONEST: this module never signs; anything else fails closed",
        "wall_ms": "reported, never gating",
        "production_admission": "NOT_EVALUATED; no receipt authorizes trust, admission, or promotion",
        "lambda_status": "Conjecture 1 (open) — advisory Lambda tightens only; never proven trust",
    }
}


class ChainError(Exception):
    """Fail-closed structural error with a stable code."""


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _canon(obj) -> bytes:
    """Strict canonical bytes: sorted keys, compact separators, finite only."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _strict_canon(obj) -> bytes:
    """Canonical bytes refusing NaN/Infinity before sealing."""
    try:
        json.dumps(obj, allow_nan=False)
    except ValueError as exc:
        raise ChainError("NONFINITE_REFUSED") from exc
    return _canon(obj)


def _bad_constant(name):
    raise ChainError("STRICT_LOAD_NONFINITE")


def strict_load(text):
    """JSON load refusing duplicate keys, NaN and Infinity. Fail-closed."""
    def _no_dupes(pairs):
        seen = set()
        for key, _ in pairs:
            if key in seen:
                raise ChainError("STRICT_LOAD_DUPLICATE_KEY")
            seen.add(key)
        return dict(pairs)

    if not isinstance(text, str):
        raise ChainError("STRICT_LOAD_MALFORMED")
    try:
        return json.loads(text, object_pairs_hook=_no_dupes, parse_constant=_bad_constant)
    except ChainError:
        raise
    except Exception as exc:
        raise ChainError("STRICT_LOAD_MALFORMED") from exc


def normalize_relpath(path) -> str:
    """Run-relative POSIX path; backslashes normalized, drives refused."""
    if not isinstance(path, str) or not path:
        raise ChainError("RELPATH_MALFORMED")
    if ":" in path:
        raise ChainError("RELPATH_DRIVE_PREFIX_REFUSED")
    if path.startswith("/") or path.startswith("\\"):
        raise ChainError("RELPATH_ABSOLUTE_REFUSED")
    norm = path.replace("\\", "/")
    if norm.startswith("/"):
        raise ChainError("RELPATH_ABSOLUTE_REFUSED")
    parts = norm.split("/")
    if ".." in parts:
        raise ChainError("RELPATH_TRAVERSAL_REFUSED")
    if any(part == "" for part in parts):
        raise ChainError("RELPATH_MALFORMED")
    return norm


def _validate_scenario(scenario, where):
    if not isinstance(scenario, dict):
        raise ChainError(where + ":SCENARIO_MALFORMED")
    for key in scenario:
        if key not in SCENARIO_KEYS:
            raise ChainError(where + ":SCENARIO_UNKNOWN_KEY:" + str(key))
    for field in ("request", "rules", "lambda_threshold"):
        if field not in scenario:
            raise ChainError(where + ":SCENARIO_MISSING:" + field)
    if not isinstance(scenario["request"], dict):
        raise ChainError(where + ":REQUEST_MALFORMED")
    rules = scenario["rules"]
    if not isinstance(rules, dict):
        raise ChainError(where + ":RULES_MALFORMED")
    for key in rules:
        if key not in RULES_KEYS:
            raise ChainError(where + ":RULES_UNKNOWN_KEY:" + str(key))
        val = rules[key]
        if not isinstance(val, list) or any(not isinstance(x, str) or not x for x in val):
            raise ChainError(where + ":RULES_LIST_OF_NONEMPTY_STR:" + str(key))
    lt = scenario["lambda_threshold"]
    if isinstance(lt, bool) or not isinstance(lt, (int, float)):
        raise ChainError(where + ":THRESHOLD_MALFORMED")
    if not 0.0 <= float(lt) <= 1.0:
        raise ChainError(where + ":THRESHOLD_RANGE")
    axes = scenario.get("gov_axes")
    if axes is not None:
        if not isinstance(axes, list) or any(isinstance(a, bool) or not isinstance(a, (int, float)) for a in axes):
            raise ChainError(where + ":AXES_MALFORMED")
    weights = scenario.get("gov_weights")
    if weights is not None:
        if not isinstance(weights, list) or any(isinstance(w, bool) or not isinstance(w, (int, float)) for w in weights):
            raise ChainError(where + ":WEIGHTS_MALFORMED")


def _build_policy(rules):
    hooks = [allow_if_capability(c) for c in rules.get("allow_capabilities", [])]
    if rules.get("deny_actions"):
        hooks.append(deny_if_action_in(set(rules["deny_actions"])))
    hooks.extend(deny_if_flag(f) for f in rules.get("deny_flags", []))
    return deny_by_default(hooks)


def _run_kernel(scenario) -> dict:
    """Run the kernel once and return its JSON-able, deterministic verdict."""
    policy = _build_policy(scenario["rules"])
    chain = UnifiedReceiptChain()
    gate = GovernedGate(
        policy=policy,
        lambda_threshold=float(scenario["lambda_threshold"]),
        chain=chain,
    )
    decision = gate.decide(
        request=scenario["request"],
        gov_axes=scenario.get("gov_axes"),
        gov_weights=scenario.get("gov_weights"),
    )
    verify = UnifiedReceiptChain.verify_json(chain.to_json())
    return {
        "gate": {
            "verdict": decision.verdict,
            "reason": decision.reason,
            "dominant": decision.dominant,
            "policy": decision.policy,
            "advisory": decision.advisory,
            "receipt_digest": (decision.receipt or {}).get("digest"),
        },
        "chain": {
            "verify": [bool(verify[0]), int(verify[1]), int(verify[2])],
            "head": chain.head(),
            "count": chain.count(),
            "record_digests": [r["digest"] for r in chain.tail(1000)],
        },
    }


def _validate_record_shape(record, where):
    if not isinstance(record, dict):
        raise ChainError(where + ":RECORD_MALFORMED")
    for field in ("relpath", "scenario", "recorded_verdict"):
        if field not in record:
            raise ChainError(where + ":RECORD_MISSING_FIELD:" + field)
    normalize_relpath(record["relpath"])
    _validate_scenario(record["scenario"], where + ":SCENARIO")
    if not isinstance(record["recorded_verdict"], dict):
        raise ChainError(where + ":RECORD_VERDICT_MALFORMED")


def make_record(relpath, scenario):
    """Build a record by RUNNING the kernel. No verdict parameter."""
    rel = normalize_relpath(relpath)
    _validate_scenario(scenario, "RECORD")
    try:
        verdict = _run_kernel(scenario)
    except ChainError:
        raise
    except Exception as exc:
        raise ChainError("RECORD_KERNEL_REFUSED:" + type(exc).__name__) from exc
    return {"relpath": rel, "scenario": scenario, "recorded_verdict": verdict}


def record_id(record) -> str:
    """Deterministic record identity: sha256 over strict canonical bytes."""
    _validate_record_shape(record, "RECORD")
    return _sha256_hex(_strict_canon(record))


def replay_record(record):
    """Re-run the kernel in-package and COMPUTE parity. Never trusted."""
    _validate_record_shape(record, "REPLAY")
    try:
        replayed = _run_kernel(record["scenario"])
    except Exception as exc:
        raise ChainError("REPLAY_KERNEL_REFUSED:" + type(exc).__name__) from exc
    parity = _canon(replayed) == _canon(record["recorded_verdict"])
    return {"relpath": record["relpath"], "parity": bool(parity), "replayed_verdict": replayed}


def _validate_spec(spec, where):
    if not isinstance(spec, dict):
        raise ChainError(where + ":SPEC_MALFORMED")
    for flag in SYNTH_SPEC_FLAGS:
        if flag not in spec:
            raise ChainError(where + ":SPEC_MISSING_FLAG:" + flag)
        if not isinstance(spec[flag], bool):
            raise ChainError(where + ":SPEC_FLAG_NOT_BOOL:" + flag)
    for key in spec:
        if key not in SYNTH_SPEC_FLAGS:
            raise ChainError(where + ":SPEC_UNKNOWN_FLAG:" + key)


def build_chain(records, spec, prev=GENESIS):
    """Seal records into an honest unsigned chain."""
    _validate_spec(spec, "BUILD")
    if not isinstance(records, (list, tuple)) or len(records) == 0:
        raise ChainError("BUILD:NO_RECORDS")
    if not isinstance(prev, str) or len(prev) != 64:
        raise ChainError("BUILD:PREV_MALFORMED")
    seen = set()
    inputs = {}
    checked = []
    for record in records:
        _validate_record_shape(record, "BUILD")
        rel = record["relpath"]
        if rel in seen:
            raise ChainError("BUILD:DUPLICATE_RELPATH:" + rel)
        seen.add(rel)
        checked.append(record)
        inputs[rel] = _sha256_hex(_strict_canon(record))
    chain = {
        "kind": CHAIN_KIND,
        "spec": spec,
        "inputs": inputs,
        "records": checked,
        "prev": prev,
        "signature": UNSIGNED_HONEST,
        "production_admission": PRODUCTION_ADMISSION,
        "labels": LABELS_HONESTY["labels"],
        "self_hash": "",
    }
    chain["self_hash"] = _sha256_hex(_strict_canon(chain))
    return chain


def _hash_is_hex64(value):
    return isinstance(value, str) and len(value) == 64 and all(c in "0123456789abcdef" for c in value)


def verify_receipts(chain):
    """Fail-closed, probe-free verification: re-run the kernel per record."""
    t0 = time.monotonic()
    fail_reasons = []
    n_audited = 0
    parity_pass = 0

    if not isinstance(chain, dict):
        raise ChainError("VERIFY:CHAIN_MALFORMED")
    if chain.get("kind") != CHAIN_KIND:
        raise ChainError("VERIFY:KIND_MISMATCH")
    if chain.get("signature") != UNSIGNED_HONEST:
        fail_reasons.append("SIGNATURE_NOT_UNSIGNED_HONEST")

    spec = chain.get("spec")
    inputs = chain.get("inputs")
    records = chain.get("records")
    prev = chain.get("prev")
    self_hash = chain.get("self_hash")

    spec_ok = True
    try:
        _validate_spec(spec, "VERIFY")
    except ChainError as exc:
        spec_ok = False
        fail_reasons.append(str(exc))
    if not _hash_is_hex64(prev or ""):
        fail_reasons.append("PREV_MALFORMED")
    if not _hash_is_hex64(self_hash or ""):
        fail_reasons.append("SELF_HASH_MALFORMED")

    recomputed = dict(chain)
    recomputed["self_hash"] = ""
    try:
        expect = _sha256_hex(_strict_canon(recomputed))
    except ChainError as exc:
        expect = None
        fail_reasons.append("CHAIN_NONFINITE:" + str(exc))
    if expect is not None and self_hash != expect:
        fail_reasons.append("SELF_HASH_MISMATCH")

    if not isinstance(inputs, dict):
        fail_reasons.append("INPUTS_MALFORMED")
    if not isinstance(records, list) or not records:
        fail_reasons.append("RECORDS_MALFORMED")
        records = []

    seen = set()
    for index, record in enumerate(records):
        where = "VERIFY:RECORD[%d]" % index
        try:
            _validate_record_shape(record, where)
        except ChainError as exc:
            fail_reasons.append(str(exc))
            continue
        rel = record["relpath"]
        if rel in seen:
            fail_reasons.append(where + ":DUPLICATE_RELPATH")
            continue
        seen.add(rel)
        n_audited += 1
        try:
            rendered = _sha256_hex(_strict_canon(record))
        except ChainError as exc:
            fail_reasons.append(where + ":NONFINITE:" + str(exc))
            continue
        if not isinstance(inputs, dict) or inputs.get(rel) != rendered:
            fail_reasons.append(where + ":INPUT_HASH_MISMATCH")
            continue
        try:
            outcome = replay_record(record)
        except ChainError as exc:
            fail_reasons.append(where + ":REPLAY:" + str(exc))
            continue
        if outcome["parity"]:
            parity_pass += 1
        else:
            fail_reasons.append(where + ":PARITY_FAIL")

    if spec_ok and isinstance(inputs, dict) and seen:
        for rel in inputs:
            if rel not in seen:
                fail_reasons.append("VERIFY:INPUT_ORPHAN:" + str(rel))

    reported_ms = round((time.monotonic() - t0) * 1000.0, 3)
    decision = "VERIFIED" if not fail_reasons else "REJECTED"
    return {
        "decision": decision,
        "fail_reasons": fail_reasons,
        "n_audited": n_audited,
        "parity_pass": parity_pass,
        "wall_ms": reported_ms,
        "production_admission": PRODUCTION_ADMISSION,
    }


def _scenario(request, rules, threshold, axes=None, weights=None):
    s = {"request": request, "rules": rules, "lambda_threshold": threshold}
    if axes is not None:
        s["gov_axes"] = axes
    if weights is not None:
        s["gov_weights"] = weights
    return s


def synth_fixture_set(spec):
    """Deterministic scenario fixtures chosen by bool flags.

    Every scenario is pure data: the kernel runs offline, no crypto path exists
    in this kernel at all, so bundles replay identically everywhere. Honest
    BLOCK verdicts are valid recorded evidence.
    """
    _validate_spec(spec, "SYNTH")
    fixtures = []
    allow = {"allow_capabilities": ["run_norm"], "deny_actions": [], "deny_flags": []}
    if spec["hard_deny"]:
        rules = {"allow_capabilities": ["run_norm"], "deny_actions": [], "deny_flags": ["exfiltration"]}
        fixtures.append(("hard-deny", _scenario({"capabilities": ["run_norm"], "action": "rms_norm", "exfiltration": True}, rules, 0.8, [0.99, 0.99])))
    if spec["deny_default"]:
        fixtures.append(("deny-default", _scenario({}, {"allow_capabilities": [], "deny_actions": [], "deny_flags": []}, 0.8)))
    if spec["advisory_veto"]:
        fixtures.append(("advisory-veto", _scenario({"capabilities": ["run_norm"], "action": "rms_norm"}, allow, 0.8, [0.1])))
    if spec["allow_clean"]:
        fixtures.append(("allow-clean", _scenario({"capabilities": ["run_norm"], "action": "rms_norm"}, allow, 0.8, [0.95, 0.99])))
    if spec["zero_axis"]:
        fixtures.append(("zero-axis", _scenario({"capabilities": ["run_norm"], "action": "rms_norm"}, allow, 0.5, [0.99, 0.0])))
    if spec["no_axes"]:
        fixtures.append(("no-axes", _scenario({"capabilities": ["run_norm"], "action": "rms_norm"}, allow, 0.8)))
    if spec["multi_run"]:
        fixtures.append(("allow-clean-run2", _scenario({"capabilities": ["run_norm"], "action": "rms_norm"}, allow, 0.8, [0.96, 0.97])))
    if not fixtures:
        raise ChainError("SYNTH:NO_FIXTURES_SELECTED")
    return fixtures


def build_synth_rundir(root, spec):
    """Render fixture files under root/runs/<name>/ and return records."""
    fixtures = synth_fixture_set(spec)
    if not isinstance(root, str) or not root:
        raise ChainError("SYNTH:ROOT_MALFORMED")
    records = []
    relpaths = []
    for name, scenario in fixtures:
        rel = "runs/%s/scenario.json" % name
        path = os.path.join(root, rel.replace("/", os.sep))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, "wb") as handle:
            handle.write(_strict_canon(scenario))
        relpaths.append(rel)
        records.append(make_record(rel, scenario))
    return records, relpaths


def probe_engines():
    """MEASURE the kernel own deterministic controls c1-c10 (all crypto-free).

    This kernel has no cryptography path at all, so all ten controls are
    crypto-free by construction. Probes are measurements, not quality claims.
    """
    probes = []

    def measure(pid, fn):
        try:
            ok, detail = fn()
        except Exception as exc:  # probe must never crash the bundle
            ok, detail = False, "EXC:" + type(exc).__name__
        probes.append({"probe": pid, "ok": bool(ok), "detail": str(detail)})

    def _c1():
        obj = {"b": 1, "a": 2}
        one = _canon(obj)
        two = _canon(obj)
        return one == two and isinstance(one, bytes), "canon_determinism"

    def _c2():
        got = _canon({"b": 1, "a": 2})
        return got == b'{"a":2,"b":1}', "canon_sorted_compact"

    def _c3():
        s = _scenario({"capabilities": ["run_norm"], "exfiltration": True},
                      {"allow_capabilities": ["run_norm"], "deny_actions": [], "deny_flags": ["exfiltration"]}, 0.8, [0.99, 0.99])
        v = _run_kernel(s)
        return v["gate"]["verdict"] == "BLOCK" and v["gate"]["dominant"] == DOMINANT_HARD, "hard_deny_dominates:" + v["gate"]["dominant"]

    def _c4():
        s = _scenario({}, {"allow_capabilities": [], "deny_actions": [], "deny_flags": []}, 0.8)
        v = _run_kernel(s)
        return v["gate"]["verdict"] == "BLOCK" and v["gate"]["policy"]["code"] == "DENY_DEFAULT", "code:" + str(v["gate"]["policy"]["code"])

    def _c5():
        s = _scenario({"capabilities": ["run_norm"]}, {"allow_capabilities": ["run_norm"], "deny_actions": [], "deny_flags": []}, 0.8, [0.1])
        v = _run_kernel(s)
        return v["gate"]["verdict"] == "BLOCK" and v["gate"]["dominant"] == DOMINANT_ADVISORY, "advisory_veto:" + v["gate"]["dominant"]

    def _c6():
        s = _scenario({"capabilities": ["run_norm"], "exfiltration": True},
                      {"allow_capabilities": ["run_norm"], "deny_actions": [], "deny_flags": ["exfiltration"]}, 0.8, [0.99, 0.99])
        v = _run_kernel(s)
        return v["gate"]["verdict"] == "BLOCK" and v["gate"]["dominant"] == DOMINANT_HARD, "lambda_never_overrides_hard_deny"

    def _c7():
        s = _scenario({"capabilities": ["run_norm"]}, {"allow_capabilities": ["run_norm"], "deny_actions": [], "deny_flags": []}, 0.8, [0.95, 0.99])
        v = _run_kernel(s)
        return v["gate"]["verdict"] == "ALLOW" and v["chain"]["verify"][0] is True, "allow_clean+chain_ok"

    def _c8():
        s = _scenario({"capabilities": ["run_norm"]}, {"allow_capabilities": ["run_norm"], "deny_actions": [], "deny_flags": []}, 0.5, [0.99, 0.0])
        v = _run_kernel(s)
        return v["gate"]["advisory"]["score"] == 0.0 and v["gate"]["verdict"] == "BLOCK", "zero_axis_routes_to_zero"

    def _c9():
        s = _scenario({"capabilities": ["run_norm"]}, {"allow_capabilities": ["run_norm"], "deny_actions": [], "deny_flags": []}, 0.8)
        v = _run_kernel(s)
        return v["gate"]["verdict"] == "ALLOW" and v["gate"]["advisory"]["score"] is None, "no_axes_advisory_abstains"

    def _c10():
        s = _scenario({"capabilities": ["run_norm"]}, {"allow_capabilities": ["run_norm"], "deny_actions": [], "deny_flags": []}, 0.8, [0.95])
        v = _run_kernel(s)
        if not v["chain"]["verify"][0]:
            return False, "clean_chain_broken"
        head = v["chain"]["head"]
        return v["chain"]["count"] == 1 and isinstance(head, str) and len(head) == 64, "chain_receipt_deterministic"

    measure("c1_canon_determinism", _c1)
    measure("c2_canon_canonical_order", _c2)
    measure("c3_hard_deny_dominates", _c3)
    measure("c4_deny_by_default", _c4)
    measure("c5_advisory_veto_tightens", _c5)
    measure("c6_lambda_never_overrides_hard_deny", _c6)
    measure("c7_allow_clean_chain_ok", _c7)
    measure("c8_zero_axis_noncompensatory", _c8)
    measure("c9_no_axes_advisory_abstains", _c9)
    measure("c10_chain_receipt_deterministic", _c10)

    return {
        "probes": probes,
        "n_total": len(probes),
        "n_ok": sum(1 for p in probes if p["ok"]),
        "all_ok": all(p["ok"] for p in probes),
    }


def probe_machine():
    """Machine facts, number-or-UNAVAILABLE. Reported, never gating."""
    cpu = os.cpu_count()
    if isinstance(cpu, int) and cpu > 0:
        cpu_report = cpu
    else:
        cpu_report = "UNAVAILABLE"
    ram_report = "UNAVAILABLE"  # no stdlib RAM probe; honest unavailable
    return {"cpu": cpu_report, "ram": ram_report}
