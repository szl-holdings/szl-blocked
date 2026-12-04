# SPDX-License-Identifier: Apache-2.0
"""Adversarial test suite for the szl-blocked portability chain (FA4/TK lane).

Every vector is deterministic and offline. The suite asserts:
- records embed kernel-computed verdicts (never a verdict parameter)
- parity is recomputed on every replay; honest BLOCK verdicts are valid evidence
- the chain is fail-closed: tamper, forge, orphan, or go nonfinite and it rejects
- probes measure the kernel own controls honestly (all crypto-free here)
- no receipt authorizes trust: production_admission stays NOT_EVALUATED
- the kernel honesty boundary holds: BLOCKED output is None, hard DENY
  dominates, advisory Lambda tightens only (Conjecture 1 untouched)
"""

from __future__ import annotations

import copy
import importlib.util
import inspect
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
COPIES = ["torch-ext", "build/torch-cpu", "build/torch-universal"]  # see conftest.py


@pytest.fixture(params=COPIES)
def kernel(request, shipped_root):
    name = "_port_" + request.param.replace("/", "_").replace("-", "_")
    package = shipped_root(request.param) / "szl_blocked"
    spec = importlib.util.spec_from_file_location(
        name, package / "__init__.py", submodule_search_locations=[str(package)]
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(params=COPIES)
def port(kernel):
    name = kernel.__name__ + ".portability"
    spec = importlib.util.spec_from_file_location(
        name, Path(kernel.__file__).parent / "portability.py"
    )
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


SPEC_ALL = {k: True for k in (
    "hard_deny", "deny_default", "advisory_veto", "allow_clean",
    "zero_axis", "no_axes", "multi_run",
)}


def _scenario(request=None, allow=("run_norm",), threshold=0.8, axes=None, deny_flags=()):
    rules = {
        "allow_capabilities": list(allow),
        "deny_actions": [],
        "deny_flags": list(deny_flags),
    }
    s = {"request": dict(request or {"capabilities": ["run_norm"], "action": "rms_norm"}),
         "rules": rules, "lambda_threshold": threshold}
    if axes is not None:
        s["gov_axes"] = list(axes)
    return s


# ---------- relpath ----------

def test_relpath_ok(port):
    assert port.normalize_relpath("runs/a/scenario.json") == "runs/a/scenario.json"


def test_relpath_backslash_normalized(port):
    assert port.normalize_relpath("runs\\a.json") == "runs/a.json"


def test_relpath_drive_refused(port):
    with pytest.raises(port.ChainError, match="DRIVE"):
        port.normalize_relpath("C:/x.json")


def test_relpath_absolute_refused(port):
    with pytest.raises(port.ChainError, match="ABSOLUTE"):
        port.normalize_relpath("/etc/passwd")


def test_relpath_traversal_refused(port):
    with pytest.raises(port.ChainError, match="TRAVERSAL"):
        port.normalize_relpath("../up.json")


def test_relpath_empty_refused(port):
    with pytest.raises(port.ChainError, match="MALFORMED"):
        port.normalize_relpath("")


def test_relpath_double_slash_refused(port):
    with pytest.raises(port.ChainError, match="MALFORMED"):
        port.normalize_relpath("a//b.json")


# ---------- strict_load / canon ----------

def test_strict_load_ok(port):
    assert port.strict_load('{"a": 1, "b": [2, 3]}') == {"a": 1, "b": [2, 3]}


def test_strict_load_duplicate_key_refused(port):
    with pytest.raises(port.ChainError, match="DUPLICATE"):
        port.strict_load('{"a": 1, "a": 2}')


def test_strict_load_nan_refused(port):
    with pytest.raises(port.ChainError, match="NONFINITE"):
        port.strict_load('{"a": NaN}')


def test_strict_load_infinity_refused(port):
    with pytest.raises(port.ChainError, match="NONFINITE"):
        port.strict_load('{"a": Infinity}')


def test_strict_load_malformed_refused(port):
    with pytest.raises(port.ChainError, match="MALFORMED"):
        port.strict_load("{not json")


def test_strict_load_non_string_refused(port):
    with pytest.raises(port.ChainError, match="MALFORMED"):
        port.strict_load({"a": 1})


# ---------- scenario validation ----------

def test_scenario_unknown_key_refused(port):
    bad = dict(_scenario())
    bad["evil"] = 1
    with pytest.raises(port.ChainError, match="UNKNOWN_KEY"):
        port.make_record("runs/x.json", bad)


def test_scenario_missing_field_refused(port):
    bad = _scenario()
    del bad["lambda_threshold"]
    with pytest.raises(port.ChainError, match="MISSING"):
        port.make_record("runs/x.json", bad)


def test_scenario_bad_threshold_refused(port):
    with pytest.raises(port.ChainError, match="THRESHOLD"):
        port.make_record("runs/x.json", _scenario(threshold=1.5))


def test_scenario_bool_threshold_refused(port):
    with pytest.raises(port.ChainError, match="THRESHOLD"):
        port.make_record("runs/x.json", _scenario(threshold=True))


def test_scenario_bad_axes_refused(port):
    with pytest.raises(port.ChainError, match="AXES"):
        port.make_record("runs/x.json", _scenario(axes=["high"]))


def test_scenario_rules_unknown_key_refused(port):
    s = _scenario()
    s["rules"]["allow_all"] = True
    with pytest.raises(port.ChainError, match="RULES_UNKNOWN_KEY"):
        port.make_record("runs/x.json", s)


# ---------- make_record / replay ----------

def test_make_record_has_no_verdict_parameter(port):
    params = list(inspect.signature(port.make_record).parameters)
    assert params == ["relpath", "scenario"]
    assert "verdict" not in params


def test_make_record_shape_and_determinism(port):
    r1 = port.make_record("runs/a/scenario.json", _scenario(axes=[0.95, 0.99]))
    r2 = port.make_record("runs/a/scenario.json", _scenario(axes=[0.95, 0.99]))
    assert set(r1) == {"relpath", "scenario", "recorded_verdict"}
    assert r1 == r2
    assert r1["recorded_verdict"]["gate"]["verdict"] == "ALLOW"


def test_make_record_normalizes_relpath(port):
    r = port.make_record("runs\\a.json", _scenario())
    assert r["relpath"] == "runs/a.json"


def test_replay_parity_pass(port):
    r = port.make_record("runs/a.json", _scenario(axes=[0.95]))
    out = port.replay_record(r)
    assert out["parity"] is True


def test_replay_parity_fail_on_tampered_verdict(port):
    r = port.make_record("runs/a.json", _scenario(axes=[0.95]))
    bad = copy.deepcopy(r)
    bad["recorded_verdict"]["gate"]["verdict"] = "BLOCK"
    out = port.replay_record(bad)
    assert out["parity"] is False


def test_replay_parity_fail_on_tampered_scenario(port):
    r = port.make_record("runs/a.json", _scenario(axes=[0.95]))
    bad = copy.deepcopy(r)
    bad["scenario"]["gov_axes"] = [0.1]
    out = port.replay_record(bad)
    assert out["parity"] is False


def test_record_id_stable_and_sensitive(port):
    r1 = port.make_record("runs/a.json", _scenario(axes=[0.95]))
    r2 = port.make_record("runs/a.json", _scenario(axes=[0.95]))
    r3 = port.make_record("runs/a.json", _scenario(axes=[0.9]))
    assert port.record_id(r1) == port.record_id(r2)
    assert port.record_id(r1) != port.record_id(r3)


# ---------- build_chain / verify_receipts ----------

def test_chain_green(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_green"), SPEC_ALL)
    chain = port.build_chain(records, SPEC_ALL)
    v = port.verify_receipts(chain)
    assert v["decision"] == "VERIFIED"
    assert v["n_audited"] == len(records)
    assert v["parity_pass"] == len(records)
    assert v["fail_reasons"] == []
    assert v["production_admission"] == "NOT_EVALUATED"


def test_chain_kind_and_constants(port):
    assert port.CHAIN_KIND == "szl-blocked/portability-chain/v1"
    assert port.GENESIS == "0" * 64
    assert port.UNSIGNED_HONEST == "UNSIGNED_HONEST"
    assert port.PRODUCTION_ADMISSION == "NOT_EVALUATED"


def test_build_chain_no_records(port):
    with pytest.raises(port.ChainError, match="NO_RECORDS"):
        port.build_chain([], SPEC_ALL)


def test_build_chain_bad_prev(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_prev"), SPEC_ALL)
    with pytest.raises(port.ChainError, match="PREV"):
        port.build_chain(records, SPEC_ALL, prev="xyz")


def test_build_chain_duplicate_relpath(port):
    r = port.make_record("runs/a.json", _scenario())
    with pytest.raises(port.ChainError, match="DUPLICATE_RELPATH"):
        port.build_chain([r, r], SPEC_ALL)


def test_build_spec_unknown_flag(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_flag"), SPEC_ALL)
    bad = dict(SPEC_ALL)
    bad["extra"] = True
    with pytest.raises(port.ChainError, match="SPEC_UNKNOWN_FLAG"):
        port.build_chain(records, bad)


def test_build_spec_missing_flag(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_miss"), SPEC_ALL)
    bad = dict(SPEC_ALL)
    del bad["hard_deny"]
    with pytest.raises(port.ChainError, match="SPEC_MISSING_FLAG"):
        port.build_chain(records, bad)


def test_verify_kind_mismatch(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_kind"), SPEC_ALL)
    chain = port.build_chain(records, SPEC_ALL)
    chain["kind"] = "other/v1"
    with pytest.raises(port.ChainError, match="KIND_MISMATCH"):
        port.verify_receipts(chain)


def test_verify_rejects_forged_signature(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_sig"), SPEC_ALL)
    chain = port.build_chain(records, SPEC_ALL)
    chain["signature"] = "FAKE_SIG"
    v = port.verify_receipts(chain)
    assert v["decision"] == "REJECTED"
    assert "SIGNATURE_NOT_UNSIGNED_HONEST" in v["fail_reasons"]


def test_verify_self_hash_tamper(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_sh"), SPEC_ALL)
    chain = port.build_chain(records, SPEC_ALL)
    chain["self_hash"] = "0" * 64
    v = port.verify_receipts(chain)
    assert v["decision"] == "REJECTED"
    assert "SELF_HASH_MISMATCH" in v["fail_reasons"]


def test_verify_input_hash_tamper(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_in"), SPEC_ALL)
    chain = port.build_chain(records, SPEC_ALL)
    key = next(iter(chain["inputs"]))
    chain["inputs"][key] = "1" * 64
    chain["self_hash"] = ""
    import hashlib as _h, json as _j
    chain["self_hash"] = _h.sha256(_j.dumps(chain, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    v = port.verify_receipts(chain)
    assert v["decision"] == "REJECTED"
    assert any("INPUT_HASH_MISMATCH" in f for f in v["fail_reasons"])


def test_verify_orphan_input(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_or"), SPEC_ALL)
    chain = port.build_chain(records, SPEC_ALL)
    chain["inputs"]["runs/ghost.json"] = "2" * 64
    import hashlib as _h, json as _j
    chain["self_hash"] = ""
    chain["self_hash"] = _h.sha256(_j.dumps(chain, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    v = port.verify_receipts(chain)
    assert v["decision"] == "REJECTED"
    assert any("INPUT_ORPHAN" in f for f in v["fail_reasons"])


def test_verify_parity_fail_on_tampered_record(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_pf"), SPEC_ALL)
    records[0]["recorded_verdict"]["gate"]["verdict"] = "BLOCK" if records[0]["recorded_verdict"]["gate"]["verdict"] == "ALLOW" else "ALLOW"
    chain = port.build_chain(records, SPEC_ALL)
    v = port.verify_receipts(chain)
    assert v["decision"] == "REJECTED"
    assert any("PARITY_FAIL" in f for f in v["fail_reasons"])


def test_verify_nonfinite_record_rejected(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_nf"), SPEC_ALL)
    records[0]["scenario"]["lambda_threshold"] = float("nan") if False else records[0]["scenario"]["lambda_threshold"]
    chain = port.build_chain(records, SPEC_ALL)
    chain["records"][0]["note"] = float("nan")
    import hashlib as _h, json as _j
    try:
        chain["self_hash"] = _h.sha256(_j.dumps({k: v for k, v in chain.items() if k != "self_hash"}, sort_keys=True, separators=(",", ":"), allow_nan=True).encode()).hexdigest()
    except ValueError:
        chain["self_hash"] = "3" * 64
    v = port.verify_receipts(chain)
    assert v["decision"] == "REJECTED"


# ---------- fixtures / synth rundir ----------

def test_synth_no_fixtures_selected(port):
    with pytest.raises(port.ChainError, match="NO_FIXTURES"):
        port.synth_fixture_set({k: False for k in SPEC_ALL})


def test_fixture_hard_deny(port):
    recs = {name: s for name, s in port.synth_fixture_set({**{k: False for k in SPEC_ALL}, "hard_deny": True})}
    r = port.make_record("runs/hard-deny/scenario.json", recs["hard-deny"])
    assert r["recorded_verdict"]["gate"]["verdict"] == "BLOCK"
    assert r["recorded_verdict"]["gate"]["dominant"] == "HARD_SECURITY"


def test_fixture_deny_default(port):
    fx = {name: s for name, s in port.synth_fixture_set({**{k: False for k in SPEC_ALL}, "deny_default": True})}
    r = port.make_record("runs/deny-default/scenario.json", fx["deny-default"])
    assert r["recorded_verdict"]["gate"]["verdict"] == "BLOCK"
    assert r["recorded_verdict"]["gate"]["policy"]["code"] == "DENY_DEFAULT"


def test_fixture_advisory_veto(port):
    fx = {name: s for name, s in port.synth_fixture_set({**{k: False for k in SPEC_ALL}, "advisory_veto": True})}
    r = port.make_record("runs/advisory-veto/scenario.json", fx["advisory-veto"])
    assert r["recorded_verdict"]["gate"]["verdict"] == "BLOCK"
    assert r["recorded_verdict"]["gate"]["dominant"] == "ADVISORY_LAMBDA"


def test_fixture_allow_clean(port):
    fx = {name: s for name, s in port.synth_fixture_set({**{k: False for k in SPEC_ALL}, "allow_clean": True})}
    r = port.make_record("runs/allow-clean/scenario.json", fx["allow-clean"])
    assert r["recorded_verdict"]["gate"]["verdict"] == "ALLOW"
    assert r["recorded_verdict"]["chain"]["verify"] == [True, 1, -1]


def test_fixture_zero_axis(port):
    fx = {name: s for name, s in port.synth_fixture_set({**{k: False for k in SPEC_ALL}, "zero_axis": True})}
    r = port.make_record("runs/zero-axis/scenario.json", fx["zero-axis"])
    assert r["recorded_verdict"]["gate"]["advisory"]["score"] == 0.0
    assert r["recorded_verdict"]["gate"]["verdict"] == "BLOCK"


def test_fixture_no_axes_abstains(port):
    fx = {name: s for name, s in port.synth_fixture_set({**{k: False for k in SPEC_ALL}, "no_axes": True})}
    r = port.make_record("runs/no-axes/scenario.json", fx["no-axes"])
    assert r["recorded_verdict"]["gate"]["verdict"] == "ALLOW"
    assert r["recorded_verdict"]["gate"]["advisory"]["score"] is None


def test_build_synth_rundir_writes_files(port, tmp_path):
    records, rels = port.build_synth_rundir(str(tmp_path), SPEC_ALL)
    assert len(records) == 7
    assert all(r.startswith("runs/") for r in rels)
    for rel in rels:
        assert (tmp_path / rel.replace("/", "\\")).exists() or (tmp_path / rel).exists()


# ---------- probes ----------

def test_probe_engines_10_all_ok(port):
    pe = port.probe_engines()
    assert pe["n_total"] == 10
    assert pe["n_ok"] == 10
    assert pe["all_ok"] is True


def test_probe_machine_shape(port):
    m = port.probe_machine()
    assert set(m) == {"cpu", "ram"}
    assert m["ram"] == "UNAVAILABLE"
    assert isinstance(m["cpu"], int) and m["cpu"] > 0 or m["cpu"] == "UNAVAILABLE"


# ---------- kernel honesty boundary (through the portability module) ----------

def test_blocked_result_output_is_none(kernel, port):
    called = {"n": 0}
    def fn():
        called["n"] += 1
        return "SECRET_OUTPUT"
    policy = kernel.deny_by_default([kernel.deny_if_flag("exfiltration")])
    res = kernel.governed_call(fn, policy=policy, request={"exfiltration": True}, lambda_threshold=0.8, gov_axes=[0.99])
    assert res.blocked is True
    assert res.output is None
    assert called["n"] == 0  # op NEVER ran: honest refusal, not fake green


def test_allowed_result_binds_output(kernel, port):
    policy = kernel.deny_by_default([kernel.allow_if_capability("run_norm")])
    res = kernel.governed_call(lambda: 42, policy=policy, request={"capabilities": ["run_norm"]}, lambda_threshold=0.8, gov_axes=[0.99])
    assert res.allowed is True
    assert res.output == 42
    d = res.as_dict()
    assert d["allowed"] is True and d["output_receipt_digest"]


def test_hard_deny_dominates_advisory_allow(kernel, port):
    policy = kernel.deny_by_default([kernel.allow_if_capability("run_norm"), kernel.deny_if_flag("exfiltration")])
    gate = kernel.GovernedGate(policy=policy, lambda_threshold=0.8)
    d = gate.decide(request={"capabilities": ["run_norm"], "exfiltration": True}, gov_axes=[0.99, 0.99])
    assert d.verdict == "BLOCK" and d.dominant == "HARD_SECURITY"


def test_advisory_tightens_only(kernel, port):
    policy = kernel.deny_by_default([kernel.allow_if_capability("run_norm")])
    gate = kernel.GovernedGate(policy=policy, lambda_threshold=0.8)
    high = gate.decide(request={"capabilities": ["run_norm"]}, gov_axes=[0.99])
    low = gate.decide(request={"capabilities": ["run_norm"]}, gov_axes=[0.1])
    assert high.verdict == "ALLOW"
    assert low.verdict == "BLOCK" and low.dominant == "ADVISORY_LAMBDA"


def test_lambda_status_conjecture1_untouched(kernel, port):
    r = port.make_record("runs/a.json", _scenario(axes=[0.95]))
    attrs = r["recorded_verdict"]["gate"]
    assert "Conjecture 1" in port.LAMBDA_STATUS
    chain = port.build_chain([r], {k: False for k in SPEC_ALL} | {"allow_clean": True})
    assert chain["labels"]["lambda_status"].startswith("Conjecture 1")


def test_chain_production_admission_not_evaluated(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_pa"), SPEC_ALL)
    chain = port.build_chain(records, SPEC_ALL)
    assert chain["production_admission"] == "NOT_EVALUATED"
    v = port.verify_receipts(chain)
    assert v["production_admission"] == "NOT_EVALUATED"


def test_wall_ms_reported_never_gating(port):
    records, _ = port.build_synth_rundir(str(ROOT / ".t_runs_w"), SPEC_ALL)
    chain = port.build_chain(records, SPEC_ALL)
    v = port.verify_receipts(chain)
    assert isinstance(v["wall_ms"], (int, float)) and v["wall_ms"] >= 0
    assert v["decision"] == "VERIFIED"  # wall_ms did not gate anything


def test_record_kernel_refused_fail_closed(port):
    s = _scenario(axes=[0.95])
    s["gov_weights"] = [1.0, 2.0]  # weights must match axis count -> kernel raises
    with pytest.raises(port.ChainError, match="KERNEL_REFUSED"):
        port.make_record("runs/x.json", s)
