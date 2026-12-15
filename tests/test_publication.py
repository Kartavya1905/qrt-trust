"""Licence safeguard: the publication guard must block real-evidence paths and allow code/docs."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))
import check_publication as CP  # noqa: E402


def test_blocks_restricted_paths():
    bad = ["results/m13/pause1/observations.jsonl", "ui/reports/x.html", "a/b/guest.kev", "r/guest.txt.gz",
           "r/guest.txt", "results/m3/host.dat", "docs/private/RESULTS_LOCAL.md"]
    assert CP.blocked(bad) == bad


def test_allows_code_and_public_docs():
    ok = ["host/qrt_trust/repair.py", "tests/test_repair.py", "docs/LICENSE_COMPLIANCE.md", "README.md",
          "target/qrt_witness.c", "experiments/run_factorial.sh", ".gitignore"]
    assert CP.blocked(ok) == []
