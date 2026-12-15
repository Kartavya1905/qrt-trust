"""M7 tests: overhead study + ground-truth evaluation. SYNTHETIC exports (labelled) test the logic; REAL tests read results/m7."""
import json
from pathlib import Path

import pytest

from qrt_trust import experiment as E
from qrt_trust import schema as S

ROOT = Path(__file__).resolve().parents[1]
R7 = ROOT / "results" / "m7"
CPS = 2_000_000_000


def export(path, resp_us, miss_every=0, d_us=5000, w_us=2000, p_us=10000, n=200):
    """SYNTHETIC export: job i released at i*period, completes resp_us later."""
    hdr = {"type": "header", "format": "qrt-workload-export/1", "cycles_per_sec": CPS, "base_cycles": 0, "base_mono_ns": 0, "base_window_cycles": 1,
           "first_release_mono_ns": 0, "pid": 1, "tid": 1, "pinned_cpu": 0, "num_cpus": 1, "priority": 20, "policy": "SCHED_FIFO",
           "period_us": p_us, "deadline_us": d_us, "work_us": w_us, "jobs": n, "delay_us": 0, "delay_every": 0, "markers": True, "sysname": "QNX", "release": "8.0.0"}
    lines = [json.dumps(hdr)]
    for i in range(n):
        rel = i * p_us * CPS // 10**6
        r = resp_us + (7000 if miss_every and i % miss_every == 0 else 0)
        lines.append(json.dumps({"type": "job", "i": i, "release": rel, "start": rel + 100 * CPS // 10**6 // 1000, "end": rel + r * CPS // 10**6,
                                 "deadline": rel + d_us * CPS // 10**6, "injected_cycles": 0}))
    Path(path).write_text("\n".join(lines) + "\n")
    return Path(path)


def runs(tmp, tag, resp):
    return [export(tmp / f"{tag}{i}.jsonl", r) for i, r in enumerate(resp)]


def test_overhead_acceptable_when_difference_small(tmp_path):
    ov = E.overhead(runs(tmp_path, "b", [2100, 2110, 2105]), runs(tmp_path, "i", [2150, 2160, 2170]))
    assert ov["state"] == "measured" and ov["acceptable"] is True and "this workload" in ov["summary"]


def test_overhead_rejected_when_median_shift_large(tmp_path):
    ov = E.overhead(runs(tmp_path, "b", [2100] * 3), runs(tmp_path, "i", [2600] * 3))      # +500 us > 5% of 5 ms
    assert ov["state"] == "measured" and ov["acceptable"] is False


def test_overhead_rejected_when_miss_rate_rises(tmp_path):
    b = runs(tmp_path, "b", [2100] * 3)
    i = [export(tmp_path / f"i{k}.jsonl", 2100, miss_every=10) for k in range(3)]
    assert E.overhead(b, i)["acceptable"] is False


def test_overhead_unavailable_with_too_few_or_mismatched_runs(tmp_path):
    b, i = runs(tmp_path, "b", [2100] * 3), runs(tmp_path, "i", [2100] * 3)
    assert E.overhead(b[:2], i)["state"] == "unavailable"
    other = [export(tmp_path / f"o{k}.jsonl", 2100, d_us=6000) for k in range(3)]
    ov = E.overhead(b, other)
    assert ov["state"] == "unavailable" and ov["acceptable"] is False and "different workload" in ov["summary"]


def test_overhead_never_defaults_to_acceptable():
    ov = E.overhead([], [])
    assert ov["acceptable"] is False and ov["state"] == "unavailable"


# --- REAL ------------------------------------------------------------------------------------------------------------------------------
needs_real = pytest.mark.skipif(not (R7 / "overhead.json").exists(), reason="M7 evidence not present")


def jl(p):
    return [json.loads(l) for l in Path(p).read_text().splitlines() if l.strip()]


@needs_real
def test_real_overhead_study_is_recomputable_from_raw_exports():
    stored = json.loads((R7 / "overhead.json").read_text())
    again = E.overhead([R7 / f"bare{i}" / "w.jsonl" for i in (1, 2, 3)], [R7 / f"clean{i}" / "w.jsonl" for i in (1, 2, 3)])
    assert again == stored and stored["state"] == "measured"
    assert len(stored["bare"]) == len(stored["instrumented"]) == 3


@needs_real
@pytest.mark.parametrize("n", ["clean1", "clean2", "clean3", "app", "host", "guest"])
def test_real_verdicts_valid_and_preserve_outcomes(n):
    v = jl(R7 / n / "qualify" / "verdicts.jsonl")
    assert len(v) == 600
    for x in v:
        assert S.validate(x, "qualification_verdict") == []
        if x["qualification"] == "QUALIFIED":
            assert all(b == "yes" for b in x["evidence_basis"].values())
    ov = json.loads((R7 / "overhead.json").read_text())
    s = json.loads((R7 / n / "qualify" / "summary.json").read_text())
    assert s["run_context"]["overhead"][0] == ("yes" if ov["acceptable"] else "no")


@needs_real
def test_real_clean_runs_qualify_pass_jobs_only_when_evidence_is_complete():
    q = sum(x["qualification"] == "QUALIFIED" for n in ("clean1", "clean2", "clean3") for x in jl(R7 / n / "qualify" / "verdicts.jsonl"))
    ov = json.loads((R7 / "overhead.json").read_text())
    if ov["acceptable"]:
        assert q > 1000                                  # most of 1800 clean jobs qualify when overhead is shown acceptable
    else:
        assert q == 0                                    # overhead not acceptable -> nothing may qualify


@needs_real
def test_real_ground_truth_app_host_guest():
    t = {n: json.loads((R7 / n / "truth.json").read_text()) for n in ("app", "host", "guest")}
    assert t["app"]["recall_on_failed_jobs_with_truth"] >= 0.9
    assert t["app"]["false_attribution_on_failed_jobs_without_truth"] == 0.0              # no APPLICATION label on jobs without injected delay
    assert t["guest"]["recall_on_failed_jobs_with_truth"] >= 0.9
    assert t["host"]["recall_on_failed_jobs_with_truth"] >= 0.9
    assert t["host"]["abstained_or_other_with_truth"] == t["host"]["fail_with_truth"].get("UNKNOWN", 0)   # misses are abstentions, not wrong classes
    assert t["host"]["contaminated_flag_rate_inside_contention"] > 3 * t["host"]["contaminated_flag_rate_outside_contention"]


@needs_real
def test_real_truth_is_recomputable_from_injection_records():
    for n in ("app", "host", "guest"):
        d = R7 / n
        assert E.evaluate(n, d) == json.loads((d / "truth.json").read_text())
