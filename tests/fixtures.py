"""SYNTHETIC fixtures. Every object is labelled provenance.state == 'synthetic'; none is captured evidence."""
import copy

SV = "qrt-trust/1.0"
H = "a" * 64


def prov(state="synthetic", **k):
    return {"state": state, "source": "tests/fixtures.py", "note": "synthetic test fixture", **k}


def ts(cycles, domain="GUEST_CLOCKCYCLES", ns=None):
    """Raw cycles timestamp; ns unavailable unless given (no fabricated normalization)."""
    if ns is None:
        return {"clock_domain": domain, "raw": {"value": cycles, "unit": "cycles"}, "ns": None, "ns_state": "unavailable"}
    return {"clock_domain": domain, "raw": {"value": cycles, "unit": "cycles"}, "ns": ns, "ns_state": "derived"}


def unavail(reason="not observed"):
    return {"state": "unavailable", "reason": reason}


def q(v):
    return {"state": "derived", "unit": "ns", "value": v}


def qun(reason="timestamp missing"):
    return {"state": "unavailable", "unit": "ns", "value": None, "reason": reason}


def b(lo, hi):
    return {"lower_ns": lo, "upper_ns": hi}


def run_metadata():
    return {"schema_version": SV, "run_id": "r1", "created_utc": "2026-01-01T00:00:00Z", "scenario": "baseline",
            "is_synthetic": True,
            "host": {"environment": "wsl2", "os": "x", "kernel": "k", "cpu_model": "c", "logical_cpus": 4, "nested_virtualization": "unknown"},
            "qemu": {"version": "10", "accelerator": "kvm", "smp": 1, "memory_mb": 512, "command_line": "qemu"},
            "guest": {"os": "QNX", "version": "8.0.0", "kernel_image": "procnto-smp-instr", "cpus": 1},
            "clock_domains_available": ["GUEST_CLOCKCYCLES", "HOST_FTRACE"],
            "files": [{"path": "g.kev", "role": "guest_trace", "sha256": H}],
            "interventions": [{"kind": "host_cpu_burn", "target": "host", "intended_only": True}],
            "provenance": prov()}


def guest_event():
    return {"schema_version": SV, "event_id": "g1", "run_id": "r1", "source": "qnx_kernel_trace", "kind": "THREAD_STATE",
            "timestamp": ts(1000), "guest_cpu": 0, "pid": 10, "tid": 1, "state": "RUNNING", "raw_name": "THREAD_RUNNING",
            "provenance": prov()}


def host_event():
    return {"schema_version": SV, "event_id": "h1", "run_id": "r1", "source": "host_ftrace", "kind": "SCHED_SWITCH",
            "timestamp": ts(5, "HOST_FTRACE", ns=5000), "host_cpu": 2, "prev_tid": 7, "next_tid": 9, "prev_state": "R",
            "provenance": prov()}


def vcpu_mapping():
    return {"schema_version": SV, "run_id": "r1", "qemu_pid_qmp": 100, "vcpu_index": 0, "tid_qmp": 101, "tid_host_trace": 101,
            "tid_translation": {"method": "identity", "offset": 0},
            "verification": {"state": "verified", "method": "comm_match"}, "accelerator": "kvm",
            "captured_at": unavail("not recorded"), "provenance": prov()}


def sync_marker():
    return {"schema_version": SV, "run_id": "r1", "sync_id": "s1", "seq": 0, "initiator": "host", "channel": "ssh",
            "host_tx": ts(1, "HOST_MONOTONIC", ns=1), "guest_rx": ts(10), "guest_tx": ts(12),
            "host_rx": unavail("receive boundary not captured"), "provenance": prov()}


def interval():
    return {"schema_version": SV, "interval_id": "i1", "run_id": "r1", "layer": "host",
            "subject": {"kind": "vcpu", "id": "0"}, "state": "RUNNABLE", "coverage": "observed",
            "clock_domain": "HOST_NORMALIZED", "start_ns": 100, "end_ns": 200,
            "uncertainty": {"start_minus_ns": 1, "start_plus_ns": 1, "end_minus_ns": 1, "end_plus_ns": 1, "basis": "empirical"},
            "provenance": prov("derived", derived_from=["h1"])}


def deadline_measurement(late=False):
    comp, dl = (1300, 1200) if late else (1100, 1200)
    return {"schema_version": SV, "run_id": "r1", "sample_id": "j1", "task_id": "t1",
            "release_time": ts(1000), "start_time": ts(1010), "completion_time": ts(comp), "deadline_time": ts(dl),
            "period_ns": 1000000, "relative_deadline_ns": 200, "priority": 20, "pid": 10, "tid": 1, "guest_cpu": 0,
            "response_time": q(comp - 1000), "lateness": q(comp - dl),
            "observed_outcome": "FAIL" if late else "PASS", "provenance": prov()}


def attribution_result():
    return {"schema_version": SV, "run_id": "r1", "sample_id": "j1", "classification": "HOST_INTERFERENCE",
            "supporting_evidence": [{"kind": "host_interval", "ref": "i1", "description": "vCPU runnable but not running"}],
            "intervals": ["i1"],
            "bounds": {k: b(0, 0) for k in ("guest_scheduling", "host_blocked", "emulation_or_timer", "application", "unexplained")}
                      | {"host_descheduled": b(80, 100)},
            "evidence_quality": "PARTIAL", "unresolved_alternatives": ["guest scheduling"], "abstention_reason": None,
            "lateness_contribution": "BOUNDED_BY_OVERLAP", "provenance": prov("derived", derived_from=["i1"])}


def qualification_verdict(qualified=False):
    yes = "yes" if qualified else "unknown"
    return {"schema_version": SV, "run_id": "r1", "sample_id": "j1", "observed_outcome": "PASS",
            "attribution": "NO_ATTRIBUTED_INTERFERENCE", "qualification": "QUALIFIED" if qualified else "UNQUALIFIED",
            "evidence_basis": {"guest_trace_complete": "yes", "host_trace_complete": yes, "vcpu_mapping_valid": "yes",
                               "clock_alignment_acceptable": "yes", "overhead_acceptable": "yes",
                               "no_unresolved_host_interference": "yes"},
            "scope": {"environment": "virtualized_qemu", "declared_purpose": "regression gate", "not_hardware_certification": True},
            "reasons": ["host trace completeness unknown"] if not qualified else [],
            "confidence_conditions": ["all evidence_basis items are yes"], "limitations": ["QEMU/KVM only; not bare metal"],
            "analysis_config_sha256": H, "input_hashes": {"g.kev": H}, "provenance": prov("derived", derived_from=["j1"])}


def evidence_completeness():
    cov = {"present": "yes", "lost_events": 0, "coverage_start": ts(1), "coverage_end": ts(9)}
    return {"schema_version": SV, "run_id": "r1", "guest_trace": cov,
            "host_trace": {"present": "unknown", "lost_events": unavail("ring-buffer stats not captured"),
                           "coverage_start": unavail("no host trace"), "coverage_end": unavail("no host trace")},
            "vcpu_mapping": "unknown", "clock_alignment": "no", "sync_markers": {"count": 0, "required_min": 8},
            "workload_samples": {"count": 10}, "missing": ["host trace", "sync markers"], "provenance": prov()}


def clock_alignment():
    return {"schema_version": SV, "run_id": "r1",
            "model": {"guest_domain": "GUEST_CLOCKCYCLES", "host_domain": "HOST_MONOTONIC", "guest_ref_cycles": 1000,
                      "host_ref_ns": 5000, "a_ns_per_cycle": 0.4, "estimate_source": "ols_low_delay"},
            "calibration": {"n_exchanges_total": 30, "n_exchanges_used": 30, "n_rejected": 0, "rejects": [], "guest_span_s": 3.0,
                            "host_span_s": 3.0, "min_rtt_ns": 40000, "median_rtt_ns": 60000},
            "rate": {"a_lo": 0.39999, "a_hi": 0.40001, "ppm_vs_nominal": 12.5},
            "uncertainty": {"basis": "empirical", "assumptions": ["affine clocks"], "halfwidth_ns_max": 30000, "halfwidth_ns_at_ref": 25000,
                            "residual_rms_ns": 900.0, "residual_max_ns": 4000.0},
            "checks": {"causality_feasible": "yes", "interpolation": {"state": "pass", "max_error_ns": None}},
            "reliability": {"state": "reliable", "reasons": [], "thresholds": {"min_exchanges": 20.0}},
            "provenance": prov("derived", derived_from=["s1"])}


BUILDERS = {
    "run_metadata": run_metadata, "guest_event": guest_event, "host_event": host_event,
    "vcpu_mapping": vcpu_mapping, "sync_marker": sync_marker, "interval": interval,
    "deadline_measurement": deadline_measurement, "attribution_result": attribution_result,
    "qualification_verdict": qualification_verdict, "evidence_completeness": evidence_completeness,
    "clock_alignment": clock_alignment,
}


def fresh(name):
    return copy.deepcopy(BUILDERS[name]())
