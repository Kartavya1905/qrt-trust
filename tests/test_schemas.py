"""M1 tests: schema validation, representability of missing evidence, semantic invariants, real M0 evidence."""
import json
from pathlib import Path

import pytest

from fixtures import fresh, ts, unavail, qun, b, deadline_measurement, qualification_verdict
from qrt_trust import invariants as inv
from qrt_trust import schema as S

ROOT = Path(__file__).resolve().parents[1]
NAMES = list(S.SCHEMA_NAMES)


# --- 1. schemas themselves ------------------------------------------------------
def test_all_schemas_present_and_supported():
    assert set(NAMES) <= {k.removesuffix(".schema.json") for k in S.load_store()}
    assert len(NAMES) == 11
    assert S.check_schema_supported() == []


# --- 2. valid fixtures / structural rejection ----------------------------------
@pytest.mark.parametrize("name", NAMES)
def test_valid_fixture_passes(name):
    assert S.validate(fresh(name), name) == []


@pytest.mark.parametrize("name", NAMES)
def test_every_required_field_is_enforced(name):
    required = S.load_store()[f"{name}.schema.json"]["required"]
    for key in required:
        obj = fresh(name)
        del obj[key]
        assert S.validate(obj, name), f"{name}: removing {key} was accepted"


@pytest.mark.parametrize("name", NAMES)
def test_unknown_property_and_wrong_version_rejected(name):
    o = fresh(name); o["surprise"] = 1
    assert S.validate(o, name)
    o = fresh(name); o["schema_version"] = "qrt-trust/0.9"
    assert S.validate(o, name)


@pytest.mark.parametrize("name", NAMES)
def test_provenance_labels_synthetic_fixtures(name):
    assert fresh(name)["provenance"]["state"] in ("synthetic", "derived")


# --- 3. missing/invalid evidence is representable without fabricated defaults ---
def test_unavailable_timestamp_and_sync_boundary_are_representable():
    assert S.validate(fresh("sync_marker"), "sync_marker") == []          # host_rx unavailable
    m = fresh("deadline_measurement"); m["completion_time"] = unavail("process killed")
    m["response_time"] = qun(); m["lateness"] = qun(); m["observed_outcome"] = "NOT_EVALUABLE"
    assert S.validate(m, "deadline_measurement") == [] and inv.check_deadline_measurement(m) == []


def test_ns_null_with_measured_state_rejected_and_unavailable_requires_null():
    e = fresh("guest_event"); e["timestamp"]["ns_state"] = "measured"          # ns is None
    assert S.validate(e, "guest_event")
    e = fresh("guest_event"); e["timestamp"]["ns"] = 5                          # state unavailable but value given
    assert S.validate(e, "guest_event")


def test_unavailable_requires_reason_and_no_value():
    assert S.validate({"state": "unavailable"}, "evidence_completeness") != []   # sanity: wrong doc
    m = fresh("deadline_measurement"); m["lateness"] = {"state": "unavailable", "unit": "ns", "value": None}
    assert S.validate(m, "deadline_measurement")                                 # no reason
    m["lateness"] = {"state": "unavailable", "unit": "ns", "value": 0, "reason": "x"}
    assert S.validate(m, "deadline_measurement")                                 # fabricated 0


def test_derived_provenance_needs_derived_from():
    e = fresh("guest_event"); e["provenance"] = {"state": "derived", "source": "x"}
    assert S.validate(e, "guest_event")


def test_thread_state_event_requires_state_and_tid():
    e = fresh("guest_event"); del e["tid"]
    assert S.validate(e, "guest_event")


def test_sched_switch_requires_prev_next():
    e = fresh("host_event"); del e["next_tid"]
    assert S.validate(e, "host_event")


def test_verified_vcpu_mapping_needs_host_tid():
    v = fresh("vcpu_mapping"); v["tid_host_trace"] = None
    assert S.validate(v, "vcpu_mapping")
    v["verification"]["state"] = "unverified"
    assert S.validate(v, "vcpu_mapping") == []


def test_interventions_must_be_marked_intended_only():
    r = fresh("run_metadata"); r["interventions"][0]["intended_only"] = False
    assert S.validate(r, "run_metadata")


def test_incomplete_evidence_report_validates():
    assert S.validate(fresh("evidence_completeness"), "evidence_completeness") == []


# --- 4. qualification / attribution contract -------------------------------------
def test_unqualified_verdict_valid_and_qualified_requires_all_yes():
    assert S.validate(fresh("qualification_verdict"), "qualification_verdict") == []
    v = fresh("qualification_verdict"); v["qualification"] = "QUALIFIED"      # host_trace_complete == unknown
    assert S.validate(v, "qualification_verdict")
    assert S.validate(qualification_verdict(qualified=True), "qualification_verdict") == []


def test_scope_must_disclaim_hardware_certification():
    v = fresh("qualification_verdict"); v["scope"]["not_hardware_certification"] = False
    assert S.validate(v, "qualification_verdict")


def test_unknown_attribution_requires_abstention_reason():
    a = fresh("attribution_result"); a["classification"] = "UNKNOWN"
    assert S.validate(a, "attribution_result")                  # reason is None
    a["abstention_reason"] = "host trace missing"
    assert S.validate(a, "attribution_result") == []
    a["lateness_contribution"] = "BOUNDED_BY_OVERLAP"
    assert inv.check_attribution(a)                              # UNKNOWN cannot claim contribution


def test_attribution_bounds_order():
    a = fresh("attribution_result"); a["bounds"]["host_descheduled"] = b(100, 80)
    assert S.validate(a, "attribution_result") == [] and inv.check_attribution(a)


# --- 5. semantic invariants ------------------------------------------------------
def test_observed_fail_cannot_be_declared_pass():
    m = deadline_measurement(late=True)
    assert inv.check_deadline_measurement(m) == []
    m["observed_outcome"] = "PASS"
    assert inv.check_deadline_measurement(m)


def test_pass_with_missing_completion_is_rejected():
    m = fresh("deadline_measurement"); m["completion_time"] = unavail("x")
    assert inv.check_deadline_measurement(m)                     # PASS but NOT_EVALUABLE expected


def test_timestamp_order_violation_detected():
    m = fresh("deadline_measurement"); m["start_time"] = ts(900)
    assert inv.check_deadline_measurement(m)


def test_different_clock_domains_are_not_compared():
    m = fresh("deadline_measurement"); m["completion_time"] = ts(1100, "GUEST_KTRACE")
    assert inv.expected_outcome(m) == "NOT_EVALUABLE"


def test_verdict_cannot_change_observed_outcome():
    m = deadline_measurement(late=True)
    v = fresh("qualification_verdict")                            # says PASS
    assert inv.check_verdict_vs_measurement(v, m)
    v["observed_outcome"] = "FAIL"
    assert inv.check_verdict_vs_measurement(v, m) == []


def test_interval_end_before_start_rejected():
    i = fresh("interval"); i["end_ns"] = 50
    assert S.validate(i, "interval") == [] and inv.check_interval(i)


# --- 6. real M0 evidence --------------------------------------------------------
@pytest.mark.parametrize("name,fname", [("run_metadata", "run_metadata.json"), ("vcpu_mapping", "vcpu_mapping.json")])
def test_real_m0_records_validate(name, fname):
    p = ROOT / "results" / "m0" / fname
    if not p.exists():
        pytest.skip("M0 evidence not present")
    obj = json.loads(p.read_text(encoding="utf-8"))
    assert S.validate(obj, name) == []
    assert obj["provenance"]["state"] != "synthetic"


def test_m0_file_hashes_match_metadata():
    import hashlib
    p = ROOT / "results" / "m0" / "run_metadata.json"
    if not p.exists():
        pytest.skip("M0 evidence not present")
    for f in json.loads(p.read_text(encoding="utf-8"))["files"]:
        data = (ROOT / f["path"]).read_bytes()
        assert hashlib.sha256(data).hexdigest() == f["sha256"]
