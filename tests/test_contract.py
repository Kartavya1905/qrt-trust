"""M16 trust contracts: validation, claim separation and evidence monotonicity.
Uses public recorded m7 runs (already published) and SYNTHETIC evidence dicts (labelled) for edge cases."""
import copy
import json
from pathlib import Path

import pytest

from qrt_trust import contract as K
from qrt_trust import report as REP

ROOT = Path(__file__).resolve().parents[1]
C = json.loads((ROOT / "contracts" / "periodic_workload.contract.json").read_text())
M7 = ROOT / "results" / "m7"
need_m7 = pytest.mark.skipif(not (M7 / "host" / "guest.txt.gz").exists(),
                             reason="recorded m7 runs are local only (licence); run on the owner's machine")


def test_example_contracts_validate():
    for p in (ROOT / "contracts").glob("*.json"):
        K.load(p)


@pytest.mark.parametrize("mutate,msg", [
    (lambda c: c["environment"].update(type="bare_metal"), "bare-metal"),
    (lambda c: c["environment"].update(claims_bare_metal=True), "bare-metal"),
    (lambda c: c.update(extra=1), "unknown fields"),
    (lambda c: c["boundaries"].update(external="internal_release_to_completion"), "must differ"),
    (lambda c: c["deadlines"].pop("internal_ns"), "deadlines.internal_ns"),
    (lambda c: c["deadlines"].update(external_ns=-1), "positive"),
    (lambda c: c["workload"].update(binary_sha256="abc"), "sha256"),
    (lambda c: c["ci_policy"].update(required_claims=["NOPE"]), "subset"),
    (lambda c: c.update(required_evidence=["guest_trace", "astrology"]), "required_evidence"),
    (lambda c: c.update(format="v0"), "format"),
    (lambda c: c["ci_policy"].update(min_qualified_fraction=2), "min_qualified_fraction"),
])
def test_invalid_contracts_fail_explicitly(mutate, msg):
    c = copy.deepcopy(C)
    mutate(c)
    with pytest.raises(K.ContractError, match=msg):
        K.validate(c)


def test_non_json_contract(tmp_path):
    p = tmp_path / "c.json"
    p.write_text("{not json")
    with pytest.raises(K.ContractError, match="JSON"):
        K.load(p)
    assert K.main(["validate", str(p)]) == 2


def _claims(run, **kw):
    return K.evaluate(C, K.load_evidence(M7 / run, **kw))


@need_m7
def test_real_runs_claims_and_ci_exit_codes():
    r = _claims("clean1")          # one natural QUALIFIED miss (recorded M8 finding)
    assert r["claims"]["INTERNAL_DEADLINE_COMPLIANCE"]["outcome"] == "REFUTED" and r["ci"]["exit_code"] == 1
    r = _claims("host")            # observed failures, none qualified: never compliance, never refuted
    assert r["claims"]["INTERNAL_DEADLINE_COMPLIANCE"]["outcome"] == "UNSUPPORTED" and r["ci"]["exit_code"] == 3
    assert r["claims"]["HOST_INTERFERENCE"]["outcome"] == "SUPPORTED"
    r = _claims("bare1")           # workload only: no evidence -> nothing supported
    assert {v["outcome"] for v in r["claims"].values()} == {"UNSUPPORTED"}


@need_m7
def test_internal_never_qualifies_external_or_regression():
    for run in ("clean2", "app", "host", "guest"):
        r = _claims(run)
        assert r["claims"]["EXTERNAL_RESPONSE_DEADLINE_COMPLIANCE"]["outcome"] == "UNSUPPORTED"
        assert r["claims"]["APPLICATION_REGRESSION"]["outcome"] == "UNSUPPORTED"


@need_m7
@pytest.mark.parametrize("run", ["clean1", "clean2", "app", "host", "guest"])
@pytest.mark.parametrize("drop", ["qualify", "verdicts", "alignment", "host_summary", "available"])
def test_removing_evidence_never_strengthens_a_claim(run, drop):
    ev = K.load_evidence(M7 / run)
    full = K.evaluate(C, ev)["claims"]
    ev2 = dict(ev)
    ev2[drop] = set() if drop == "available" else None
    less = K.evaluate(C, ev2)["claims"]
    for k in full:
        if less[k]["outcome"] == "SUPPORTED":
            assert full[k]["outcome"] == "SUPPORTED", (run, drop, k)


def _syn_ev(**over):
    """SYNTHETIC evidence: a fully acceptable, all-PASS run."""
    v = {"observed_outcome": "PASS", "qualification": "QUALIFIED"}
    ev = {"available": {"guest_trace", "host_trace", "clock_alignment", "vcpu_mapping", "overhead_study"},
          "qualify": {"guest_trace_integrity": {"state": "complete"}, "counts": {"PASS/QUALIFIED": 100}},
          "verdicts": [v] * 100, "alignment": {"uncertainty": {"halfwidth_ns_max": 250_000}, "reliability": {"state": "reliable"}},
          "host_summary": {"buffer_stats": {"lost_total": 0}}, "export_header": {"deadline_us": 5000}}
    ev.update(over)
    return ev


def test_synthetic_supported_internal_still_leaves_external_unsupported():
    r = K.evaluate(C, _syn_ev())
    assert r["claims"]["INTERNAL_DEADLINE_COMPLIANCE"]["outcome"] == "SUPPORTED" and r["ci"]["exit_code"] == 0
    assert r["claims"]["EXTERNAL_RESPONSE_DEADLINE_COMPLIANCE"]["outcome"] == "UNSUPPORTED"
    assert r["claims"]["HOST_INTERFERENCE"]["outcome"] == "REFUTED"


def test_synthetic_uncertainty_and_deadline_mismatch():
    wide = _syn_ev(alignment={"uncertainty": {"halfwidth_ns_max": 900_000}, "reliability": {"state": "reliable"}})
    assert K.evaluate(C, wide)["claims"]["INTERNAL_DEADLINE_COMPLIANCE"]["outcome"] == "UNSUPPORTED"
    other = _syn_ev(export_header={"deadline_us": 4000})
    assert K.evaluate(C, other)["claims"]["INTERNAL_DEADLINE_COMPLIANCE"]["outcome"] == "UNSUPPORTED"
    lost = _syn_ev(host_summary={"buffer_stats": {"lost_total": 5}})
    assert K.evaluate(C, lost)["claims"]["INTERNAL_DEADLINE_COMPLIANCE"]["outcome"] == "UNSUPPORTED"


def test_synthetic_binary_identity():
    c = copy.deepcopy(C)
    c["workload"]["binary_sha256"] = "a" * 64
    assert K.evaluate(c, _syn_ev(binary_sha256="b" * 64))["claims"]["INTERNAL_DEADLINE_COMPLIANCE"]["outcome"] == "UNSUPPORTED"
    assert K.evaluate(c, _syn_ev())["claims"]["INTERNAL_DEADLINE_COMPLIANCE"]["outcome"] == "UNSUPPORTED"   # identity unrecorded
    assert K.evaluate(c, _syn_ev(binary_sha256="a" * 64))["claims"]["INTERNAL_DEADLINE_COMPLIANCE"]["outcome"] == "SUPPORTED"


def test_synthetic_witness_claims():
    wc = json.loads((ROOT / "contracts" / "witness_service.contract.json").read_text())
    wc["workload"].pop("binary_sha256")
    ok = {"measured": {"external_ns": 3_000_000}, "containment": "CONSISTENT"}
    ev = {"available": {"witness"}, "witness": {"agreement": {}}, "witness_results": [ok] * 10}
    assert K.evaluate(wc, ev)["claims"]["EXTERNAL_RESPONSE_DEADLINE_COMPLIANCE"]["outcome"] == "SUPPORTED"
    ev["witness_results"] = [ok] * 9 + [{"measured": {"external_ns": 7_000_000}, "containment": "CONSISTENT"}]
    assert K.evaluate(wc, ev)["claims"]["EXTERNAL_RESPONSE_DEADLINE_COMPLIANCE"]["outcome"] == "REFUTED"
    ev["witness_results"] = [ok] * 9 + [{"measured": {"external_ns": 1_000}, "containment": "CONTRADICTORY"}]
    assert K.evaluate(wc, ev)["claims"]["EXTERNAL_RESPONSE_DEADLINE_COMPLIANCE"]["outcome"] == "UNSUPPORTED"


def test_report_renders_claims_escaped():
    r = _claims("host")
    r["contract_id"] = "<script>x</script>"
    h = REP.claims_html(r)
    assert "<script>x" not in h and "&lt;script&gt;" in h and "HOST_INTERFERENCE" in h
    assert REP.claims_html(None) == ""
