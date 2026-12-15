"""M6 tests: qualification. SYNTHETIC unit tests (labelled) + REAL checks on results/m6 (derived from the real m5 captures)."""
import copy
import json
import random
from pathlib import Path

import pytest

from qrt_trust import attribute as A
from qrt_trust import qualify as Q
from qrt_trust import schema as S
from qrt_trust import clock_sync as CS
from test_attribute import view, MS, synthetic_run, CPS
from test_clock_sync import synth

ROOT = Path(__file__).resolve().parents[1]
R6 = ROOT / "results" / "m6"
YES = {k: "yes" for k in ("guest_trace_complete", "host_trace_complete", "vcpu_mapping_valid", "clock_alignment_acceptable", "overhead_acceptable", "no_unresolved_host_interference")}


def b(**kw):
    return {**YES, **kw}


# --- SYNTHETIC rule table ---------------------------------------------------------------------------------------------------
def test_qualified_only_when_everything_is_yes():
    assert Q.qualify("PASS", "NO_ATTRIBUTED_INTERFERENCE", b())[0] == "QUALIFIED"
    assert Q.qualify("FAIL", "GUEST_SCHEDULING", b())[0] == "QUALIFIED"          # genuine failure of the system under test
    for k in YES:
        for bad in ("unknown", "no"):
            q, why = Q.qualify("PASS", "NO_ATTRIBUTED_INTERFERENCE", b(**{k: bad}))
            assert q != "QUALIFIED" and any(k in w for w in why) or q in ("HOST_CONTAMINATED", "MIXED")


def test_host_certain_gives_contaminated_mixed_gives_mixed_unknown_gives_unqualified():
    assert Q.qualify("FAIL", "HOST_INTERFERENCE", b(no_unresolved_host_interference="no"))[0] == "HOST_CONTAMINATED"
    assert Q.qualify("PASS", "HOST_INTERFERENCE", b(no_unresolved_host_interference="no"))[0] == "HOST_CONTAMINATED"
    assert Q.qualify("FAIL", "MIXED", b(no_unresolved_host_interference="no"))[0] == "MIXED"
    assert Q.qualify("FAIL", "UNKNOWN", b())[0] == "UNQUALIFIED"
    assert Q.qualify("FAIL", "EMULATION_OR_TIMER_SUSPECTED", b())[0] == "UNQUALIFIED"
    assert Q.qualify("NOT_EVALUABLE", "UNKNOWN", b())[0] == "UNQUALIFIED"


def test_property_missing_evidence_never_raises_qualification():
    rnd = random.Random(3)
    rank = {"QUALIFIED": 2, "MIXED": 1, "HOST_CONTAMINATED": 1, "UNQUALIFIED": 0}
    for _ in range(2000):
        att = rnd.choice(["NO_ATTRIBUTED_INTERFERENCE", "GUEST_SCHEDULING", "APPLICATION", "UNKNOWN", "EMULATION_OR_TIMER_SUSPECTED"])
        out = rnd.choice(["PASS", "FAIL"])
        full = Q.qualify(out, att, YES)[0]
        degraded = b(**{k: rnd.choice(["unknown", "no"]) for k in rnd.sample(list(YES), rnd.randint(1, 3)) if k != "no_unresolved_host_interference"})
        assert rank[Q.qualify(out, att, degraded)[0]] <= rank[full]
        if Q.qualify(out, att, degraded)[0] == "QUALIFIED":
            assert degraded == YES


def test_guest_trace_integrity_detects_lost_buffers():
    def txt(seqs, ends=None):
        lines = [f"t:0x1 CPU:00 CONTROL         :BUFFER             sequence = {s}, num_events = 100" for s in seqs]
        lines += ["t:0x2 CPU:00 CONTROL         :BUFFER_END         cookie1 = e6e6e6e6, cookie2 = e6e6e6e6"] * (len(seqs) if ends is None else ends)
        return "\n".join(lines)
    assert Q.guest_trace_integrity(txt([1, 2, 3, 4]))["state"] == "complete"
    g = Q.guest_trace_integrity(txt([1, 2, 4, 5]))
    assert g["state"] == "lost" and g["gaps"] == {"0": [(2, 4)]}
    assert Q.guest_trace_integrity(txt([2, 3]))["state"] == "unknown"            # does not start at 1: cannot show completeness
    assert Q.guest_trace_integrity(txt([1, 2], ends=1))["state"] == "unknown"    # truncated buffer
    assert Q.guest_trace_integrity("nothing")["state"] == "unknown"


def synthetic_ctx(overhead=True, mapping="verified"):
    al, m, ivs, ev, mp = synthetic_run(steal=False)
    mp = {"verification": {"state": mapping}}
    hs = {"buffer_stats": {"state": "measured", "lost_total": 0}, "findings": [], "interval_stats": {}}
    ov = {"state": "measured", "acceptable": True, "summary": "x"} if overhead else None
    ctx = Q.run_context(al, mp, hs, {"state": "complete"}, {"state": "verified"}, ov)
    return al, m, ivs, ev, mp, ctx


def verdicts(m, al, ivs, ev, mp, ctx, ctx_ok=True):
    views = {}
    attrs, s = A.attribute_run([m], "syn", al, ivs, mp, [] if ctx_ok else [{"code": "X", "severity": "blocking", "text": "x"}], ev, CPS, (1, 1), floor_ns=1 * MS, views_out=views)
    return Q.verdicts_for_run([m], attrs, views, ctx, s["context_ok"], {"in": "0" * 64}, "test", 1 * MS)


def test_synthetic_pass_job_qualified_with_overhead_evidence_and_not_without():
    al, m, ivs, ev, mp, ctx = synthetic_ctx(True)
    m = copy.deepcopy(m); m["observed_outcome"] = "PASS"; m["lateness"]["value"] = -MS
    v = verdicts(m, al, ivs, ev, mp, ctx)[0]
    assert v["qualification"] == "QUALIFIED" and v["attribution"] == "NO_ATTRIBUTED_INTERFERENCE" and S.validate(v, "qualification_verdict") == []
    assert v["scope"]["not_hardware_certification"] and v["scope"]["environment"] == "virtualized_qemu"
    al, m, ivs, ev, mp, ctx = synthetic_ctx(False)
    m = copy.deepcopy(m); m["observed_outcome"] = "PASS"; m["lateness"]["value"] = -MS
    v = verdicts(m, al, ivs, ev, mp, ctx)[0]
    assert v["qualification"] == "UNQUALIFIED" and any("overhead_acceptable" in r for r in v["reasons"])


def test_synthetic_host_steal_contaminates_both_pass_and_fail_and_fail_stays_fail():
    al, m, ivs, ev, mp = synthetic_run(steal=True)
    hs = {"buffer_stats": {"state": "measured", "lost_total": 0}, "findings": [], "interval_stats": {}}
    ctx = Q.run_context(al, mp, hs, {"state": "complete"}, {"state": "verified"}, {"state": "measured", "acceptable": True, "summary": "x"})
    v = verdicts(m, al, ivs, ev, mp, ctx)[0]
    assert v["observed_outcome"] == "FAIL" and v["qualification"] == "HOST_CONTAMINATED" and v["attribution"] == "HOST_INTERFERENCE"
    p = copy.deepcopy(m); p["observed_outcome"] = "PASS"; p["lateness"]["value"] = -1
    assert verdicts(p, al, ivs, ev, mp, ctx)[0]["qualification"] == "HOST_CONTAMINATED"


@pytest.mark.parametrize("bad", ["unverified", "contradicted"])
def test_synthetic_bad_mapping_never_qualifies(bad):
    al, m, ivs, ev, mp, ctx = synthetic_ctx(True, mapping=bad)
    m = copy.deepcopy(m); m["observed_outcome"] = "PASS"; m["lateness"]["value"] = -MS
    v = verdicts(m, al, ivs, ev, mp, ctx)[0]
    assert v["qualification"] == "UNQUALIFIED" and v["evidence_basis"]["vcpu_mapping_valid"] in ("unknown", "no")


def test_synthetic_unreliable_clock_never_qualifies_and_basis_is_no():
    al, m, ivs, ev, mp, ctx = synthetic_ctx(True)
    bad, _ = synth(n=300, step_at=150, step_ns=5_000_000)
    al2 = CS.fit(bad, "syn", CPS)
    hs = {"buffer_stats": {"state": "measured", "lost_total": 0}, "findings": [], "interval_stats": {}}
    ctx2 = Q.run_context(al2, mp, hs, {"state": "complete"}, {"state": "verified"}, {"state": "measured", "acceptable": True, "summary": "x"})
    m = copy.deepcopy(m); m["observed_outcome"] = "PASS"; m["lateness"]["value"] = -MS
    v = verdicts(m, al2, ivs, ev, mp, ctx2)[0]
    assert v["qualification"] == "UNQUALIFIED" and v["evidence_basis"]["clock_alignment_acceptable"] == "no"


def test_synthetic_host_trace_loss_and_missing_stats():
    al, m, ivs, ev, mp, _ = synthetic_ctx(True)
    for stat, expect in (({"state": "measured", "lost_total": 5}, "no"), ({"state": "unavailable"}, "unknown")):
        hs = {"buffer_stats": stat, "findings": [], "interval_stats": {}}
        ctx = Q.run_context(al, mp, hs, {"state": "complete"}, {"state": "verified"}, {"state": "measured", "acceptable": True, "summary": "x"})
        mm = copy.deepcopy(m); mm["observed_outcome"] = "PASS"; mm["lateness"]["value"] = -MS
        v = verdicts(mm, al, ivs, ev, mp, ctx)[0]
        assert v["qualification"] == "UNQUALIFIED" and v["evidence_basis"]["host_trace_complete"] == expect


def test_config_hash_changes_with_policy_and_is_stable():
    h = Q.config_hash()
    assert h == Q.config_hash() and h != Q.config_hash({"timer_floor_ns": 1})


# --- REAL ------------------------------------------------------------------------------------------------------------------------------
needs_real = pytest.mark.skipif(not (R6 / "natural" / "verdicts.jsonl").exists(), reason="M6 evidence not present")


def vs(n):
    return [json.loads(l) for l in (R6 / n / "verdicts.jsonl").read_text().splitlines() if l.strip()]


@needs_real
@pytest.mark.parametrize("n", ["app", "host", "guest", "natural"])
def test_real_verdicts_valid_outcomes_preserved_nothing_qualified_without_overhead_evidence(n):
    m5 = ROOT / "results" / "m5" / n / "attr" / "deadline_measurements.jsonl"
    meas = {json.loads(l)["sample_id"]: json.loads(l) for l in m5.read_text().splitlines() if l.strip()}
    v = vs(n)
    assert len(v) == len(meas) == 600
    for x in v:
        assert S.validate(x, "qualification_verdict") == []
        assert x["observed_outcome"] == meas[x["sample_id"]]["observed_outcome"]            # FAIL stays FAIL, PASS stays PASS
        assert x["qualification"] != "QUALIFIED" and x["evidence_basis"]["overhead_acceptable"] == "unknown"   # overhead not yet measured: honest
        assert x["scope"]["not_hardware_certification"] is True
    s = json.loads((R6 / n / "summary.json").read_text())
    assert s["run_context"]["overhead"][0] == "unknown" and s["guest_trace_integrity"]["state"] == "complete"


@needs_real
def test_real_host_contention_is_visible_in_qualification():
    c = lambda n, q: sum(x["qualification"] == q for x in vs(n))  # noqa: E731
    assert c("host", "HOST_CONTAMINATED") + c("host", "MIXED") > 5 * (c("natural", "HOST_CONTAMINATED") + c("natural", "MIXED"))
    host_pass = [x for x in vs("host") if x["observed_outcome"] == "PASS" and x["qualification"] == "HOST_CONTAMINATED"]
    assert len(host_pass) > 10                                                    # contaminated PASS jobs exist and are flagged, not trusted
    app_fail = [x for x in vs("app") if x["observed_outcome"] == "FAIL"]
    assert sum(x["attribution"] == "APPLICATION" for x in app_fail) >= 0.9 * len(app_fail)


@needs_real
def test_real_unqualified_reasons_name_the_missing_evidence():
    for x in vs("natural"):
        if x["qualification"] == "UNQUALIFIED" and x["observed_outcome"] == "PASS":
            assert any("overhead_acceptable is unknown" in r for r in x["reasons"])
