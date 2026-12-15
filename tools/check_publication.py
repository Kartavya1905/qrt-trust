"""Publication guard (licence safeguard, docs/LICENSE_COMPLIANCE.md).

Blocks a push when any pushed commit adds or modifies files that may carry real QNX evaluation evidence.
Usage: git pre-push hook (githooks/pre-push) or manually: python3 tools/check_publication.py <remote-ref> <local-ref>
Override only after written permission from BlackBerry: QRT_PUBLICATION_APPROVED=1.
"""
import os
import re
import subprocess
import sys

RESTRICTED = [r"^results/", r"^ui/reports/", r"\.kev$", r"(^|/)guest\.txt(\.gz)?$", r"(^|/)host\.dat$", r"^docs/private/", r"\.passport\.json$", r"\.public\.json$", r"\.qrtpkg\.zip$"]
ZERO = "0" * 40


def changed(base: str, tip: str) -> list[str]:
    if base == ZERO:          # new branch: everything not already on any remote
        rng = [tip, "--not", "--remotes"]
    else:
        rng = [f"{base}..{tip}"]
    out = subprocess.run(["git", "log", "--name-only", "--diff-filter=AMRC", "--format="] + rng,
                         capture_output=True, text=True, check=True).stdout
    return sorted({x for x in out.splitlines() if x.strip()})


def blocked(files: list[str]) -> list[str]:
    return [f for f in files if any(re.search(p, f) for p in RESTRICTED)]


def main(pairs: list[tuple[str, str]]) -> int:
    if os.environ.get("QRT_PUBLICATION_APPROVED") == "1":
        print("publication guard: override set (QRT_PUBLICATION_APPROVED=1)", file=sys.stderr)
        return 0
    bad = []
    for base, tip in pairs:
        if tip == ZERO:       # branch deletion
            continue
        bad += blocked(changed(base, tip))
    if bad:
        print("publication guard: push BLOCKED - these files may contain real QNX evaluation evidence:", file=sys.stderr)
        for f in sorted(set(bad))[:20]:
            print("  " + f, file=sys.stderr)
        print(f"  ({len(set(bad))} files). See docs/LICENSE_COMPLIANCE.md.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    if len(sys.argv) == 3:
        raise SystemExit(main([(sys.argv[1], sys.argv[2])]))
    pairs = []
    for line in sys.stdin:                      # pre-push: <local ref> <local sha> <remote ref> <remote sha>
        p = line.split()
        if len(p) == 4:
            pairs.append((p[3], p[1]))
    raise SystemExit(main(pairs))
