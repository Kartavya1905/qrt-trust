"""M9 tests: HTML evidence report. Checks content integrity (page data == analysis objects), self-containment, escaping."""
import gzip
import json
import re
from pathlib import Path

import pytest

from qrt_trust import report as R

ROOT = Path(__file__).resolve().parents[1]
R7 = ROOT / "results" / "m7"


def data_of(html):
    m = re.search(r'<script id="data" type="application/json">(.*?)</script>', html, re.S)
    return json.loads(m.group(1).replace("<\\/", "</"))


def test_render_escapes_script_terminators_and_is_self_contained():
    d = {"run_id": "x<script>", "alignment": {"reliable": True, "reasons": [], "halfwidth_ns_max": 1, "assumptions": ["a"], "n": 1}, "context": {},
         "counts": {}, "jobs": [{"id": "j", "outcome": "PASS", "qual": "QUALIFIED", "attr": "UNKNOWN", "basis": {}, "reasons": ["</script><b>evil</b>"], "lateness_ns": -1}],
         "limitations": ["l"], "scope": {}, "config_sha256": "ab" * 32}
    h = R.render(d)
    assert "<b>evil</b>" not in h.split('id="data"')[1].split("</script>")[0].replace("<\\/", "")        # terminator escaped inside the data block
    assert data_of(h)["jobs"][0]["reasons"] == ["</script><b>evil</b>"]
    assert "x&lt;script&gt;" in h
    assert not re.search(r'<(?:script|link|img)[^>]+(?:src|href)=["\']https?:', h)


needs_real = pytest.mark.skipif(not (R7 / "host" / "qualify" / "verdicts.jsonl").exists(), reason="M7 evidence not present")


@needs_real
def test_real_report_data_matches_verdicts_and_marks_uncertainty(tmp_path):
    n = "host"; d = R7 / n
    txt = tmp_path / "g.txt"; txt.write_bytes(gzip.decompress((d / "guest.txt.gz").read_bytes()))
    data = R.assemble(f"m7-{n}", d / "w.jsonl", txt, d / "sync" / "sync_exchanges.jsonl", d / "host", d / "qualify" / "verdicts.jsonl")
    vs = [json.loads(l) for l in (d / "qualify" / "verdicts.jsonl").read_text().splitlines() if l.strip()]
    assert len(data["jobs"]) == len(vs) == 600
    for j, v in zip(data["jobs"], vs):
        assert (j["outcome"], j["qual"], j["attr"], j["basis"]) == (v["observed_outcome"], v["qualification"], v["attribution"], v["evidence_basis"])
    fails = [j for j in data["jobs"] if j["outcome"] == "FAIL"]
    assert all("tl" in j for j in fails)                                          # every failure carries a timeline
    t = fails[0]["tl"]
    assert t["band"]["start_ns"][0] <= t["band"]["start_ns"][1] and t["band"]["end_ns"][0] <= t["band"]["end_ns"][1]   # uncertainty band shown
    assert data["alignment"]["halfwidth_ns_max"] > 0 and data["limitations"]
    html = R.render(data)
    assert data_of(html)["run_id"] == f"m7-{n}" and len(html) < 2_000_000
