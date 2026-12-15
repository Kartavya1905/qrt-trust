"""QRT-Trust command line (M8). One entry point over the stages; deterministic; exit codes are part of the contract.

  python -m qrt_trust analyze  ...   run correlate+attribute+qualify on one run's raw evidence       (qualify.main)
  python -m qrt_trust overhead ...   tracing-overhead study                                          (experiment.main)
  python -m qrt_trust judge [--local] [--out DIR]            one-command judge verification + views (judge.main)
  python -m qrt_trust passport build|verify|package ...      Evidence Passport V2, independent recomputing verifier (passport.main)
  python -m qrt_trust contract validate|evaluate ...   benchmark trust contract: claim-specific verdicts, CI exit code (contract.main)
  python -m qrt_trust truth    ...   ground-truth evaluation of a controlled scenario                (experiment.main)
  python -m qrt_trust validate FILE.jsonl --schema NAME      check every record against a schema + invariants
  python -m qrt_trust gate --verdicts V.jsonl [options]      CI gate over qualified results

Gate exit codes:  0 PASS (no qualified failure, enough qualified evidence, no unresolved failure)
                  1 REGRESSION (a QUALIFIED failure: genuine, not host-contaminated, evidence complete)
                  3 INCONCLUSIVE (failures exist that cannot be established as genuine, or too little qualified evidence)
                  2 usage or data error
A host-contaminated failure is never reported as a regression, and an unqualified pass is never reported as a pass.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from . import schema as S
from . import invariants as INV

GATE_DEFAULTS = {"max_qualified_fail": 0, "min_qualified_fraction": 0.9}


def gate(verdicts: list[dict], max_qualified_fail: int = 0, min_qualified_fraction: float = 0.9) -> dict:
    n = len(verdicts)
    if n == 0:
        return {"status": "ERROR", "exit_code": 2, "reason": "no verdicts"}
    c = lambda o, q: sum(v["observed_outcome"] == o and v["qualification"] == q for v in verdicts)  # noqa: E731
    qf = c("FAIL", "QUALIFIED")
    unresolved = sum(v["observed_outcome"] == "FAIL" and v["qualification"] != "QUALIFIED" for v in verdicts)
    qual = sum(v["qualification"] == "QUALIFIED" for v in verdicts)
    ne = sum(v["observed_outcome"] == "NOT_EVALUABLE" for v in verdicts)
    stats = {"jobs": n, "qualified": qual, "qualified_fraction": qual / n, "qualified_fail": qf, "unresolved_fail": unresolved,
             "host_contaminated_or_mixed": sum(v["qualification"] in ("HOST_CONTAMINATED", "MIXED") for v in verdicts), "not_evaluable": ne}
    if qf > max_qualified_fail:
        return {"status": "REGRESSION", "exit_code": 1, "reason": f"{qf} qualified failure(s) > allowed {max_qualified_fail}", **stats}
    if unresolved:
        return {"status": "INCONCLUSIVE", "exit_code": 3, "reason": f"{unresolved} failure(s) could not be qualified as genuine (host contamination or missing evidence)", **stats}
    if qual / n < min_qualified_fraction:
        return {"status": "INCONCLUSIVE", "exit_code": 3, "reason": f"only {qual / n:.1%} of jobs qualified (< {min_qualified_fraction:.0%})", **stats}
    return {"status": "PASS", "exit_code": 0, "reason": "no qualified failure; qualified evidence sufficient", **stats}


def validate_file(path: Path, schema: str) -> dict:
    bad, n = [], 0
    for i, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        n += 1
        try:
            obj = json.loads(line)
        except ValueError as e:
            bad.append(f"line {i}: invalid JSON ({e})")
            continue
        errs = S.validate(obj, schema)
        if not errs and schema == "interval":
            errs = INV.check_interval(obj)
        if not errs and schema == "attribution_result":
            errs = INV.check_attribution(obj)
        if not errs and schema == "deadline_measurement":
            errs = INV.check_deadline_measurement(obj)
        bad += [f"line {i}: {e}" for e in errs]
    return {"file": str(path), "schema": schema, "records": n, "errors": len(bad), "samples": bad[:5]}


def main(argv: Optional[list[str]] = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv or argv[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if argv else 2
    cmd, rest = argv[0], argv[1:]
    try:
        if cmd == "analyze":
            from . import qualify
            return qualify.main(rest)
        if cmd == "judge":
            from . import judge
            return judge.main(rest)
        if cmd == "passport":
            from . import passport
            return passport.main(rest)
        if cmd == "contract":
            from . import contract
            return contract.main(rest)
        if cmd in ("overhead", "truth"):
            from . import experiment
            return experiment.main([cmd] + rest)
        ap = argparse.ArgumentParser(prog=f"qrt_trust {cmd}")
        if cmd == "validate":
            ap.add_argument("file"); ap.add_argument("--schema", required=True)
            a = ap.parse_args(rest)
            r = validate_file(Path(a.file), a.schema)
            print(json.dumps(r))
            return 0 if r["errors"] == 0 and r["records"] > 0 else 1
        if cmd == "gate":
            ap.add_argument("--verdicts", required=True)
            ap.add_argument("--max-qualified-fail", type=int, default=GATE_DEFAULTS["max_qualified_fail"])
            ap.add_argument("--min-qualified-fraction", type=float, default=GATE_DEFAULTS["min_qualified_fraction"])
            a = ap.parse_args(rest)
            vs = [json.loads(l) for l in Path(a.verdicts).read_text(encoding="utf-8").splitlines() if l.strip()]
            bad = [e for v in vs for e in S.validate(v, "qualification_verdict")]
            if bad:
                print(json.dumps({"status": "ERROR", "exit_code": 2, "reason": "invalid verdict: " + bad[0]}))
                return 2
            r = gate(vs, a.max_qualified_fail, a.min_qualified_fraction)
            print(json.dumps(r))
            return r["exit_code"]
        print(f"unknown command {cmd!r}\n", file=sys.stderr)
        print(__doc__, file=sys.stderr)
        return 2
    except (OSError, ValueError, KeyError) as e:
        print(json.dumps({"status": "ERROR", "exit_code": 2, "reason": f"{type(e).__name__}: {e}"}))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
