#!/usr/bin/env python3
"""Language-neutral conformance harness: run ANY program against vectors/*.json.

    python tools/run_external.py --cmd "java -jar runner.jar" [options]

Protocol (also documented in vectors/README.md): for each vector file, the harness starts
the program fresh and writes the vector's raw JSON text to its stdin, then closes stdin. The
program must print exactly one line of stdout PER CALL IN THE VECTOR, in order: "ok", one of
our 14 fixed error codes, or "refused" (any refusal at all, for an implementation that has no
error codes of its own, or cannot tell which of our rules fired). Nothing else goes to stdout;
anything else makes that line's answer unreadable and the vector fails.

Safety: `--cmd` is split with shlex and run as an argument LIST, never through a shell, so a
vector's content (or a hostile --cmd) cannot trigger shell metacharacter expansion. Each
program run gets its own timeout (default 5s) and its stdout is capped (default 64 KiB); a
timeout, a non-zero exit, a crash, or output over the cap all count as "fail" for every call in
that vector -- they never stop the harness or the rest of the run.

`--expectations FILE` names a JSON file of {vector name: {"status": "differs_by_design" |
"not_expressible", "reason": "..."}} that OVERRIDES the computed pass/fail for the named
vectors (see examples/java-runner/expectations.json for the shape). Only "pass" and "fail" are ever
computed; "differs_by_design" and "not_expressible" are always a human judgement call recorded
here, never inferred.
"""
from __future__ import annotations

import argparse
import json
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Optional

ROOT = Path(__file__).resolve().parent.parent
DEFAULT_VECTORS = ROOT / "vectors"
VALID_ANSWERS_PREFIX = ("ok", "refused")  # plus any of the 14 error codes, checked against ErrorCode


def error_codes() -> set:
    sys.path.insert(0, str(ROOT / "src"))
    from agent_lineage import ErrorCode
    return {c.value for c in ErrorCode}


def run_one(argv: list, stdin_text: str, timeout: float, max_output: int) -> tuple:
    """Run the program once. Returns (lines_or_None, note). `lines_or_None` is None on any
    failure (timeout, crash, non-zero exit, output over the cap, or no output); `note` explains
    why, for the report."""
    try:
        proc = subprocess.run(
            argv, input=stdin_text, capture_output=True, text=True, timeout=timeout, shell=False,
        )
    except subprocess.TimeoutExpired:
        return None, f"timed out after {timeout}s"
    except OSError as exc:
        return None, f"could not start the program: {exc}"
    if len(proc.stdout.encode("utf-8", "replace")) > max_output:
        return None, f"stdout over the {max_output}-byte cap"
    if proc.returncode != 0:
        stderr_tail = proc.stderr.strip().splitlines()[-1:] or [""]
        return None, f"exited {proc.returncode}: {stderr_tail[0][:200]}"
    lines = [ln.strip() for ln in proc.stdout.splitlines() if ln.strip()]
    if not lines:
        return None, "no output"
    return lines, None


def score_call(expect: str, answer: Optional[str], codes: set) -> tuple:
    """(verdict, exact) where verdict is "pass" or "fail", and exact says whether the answer
    named the specific rule (False for a generic "refused" matched against an exact-code
    vector: it is still counted as a pass -- the rule WAS enforced -- but flagged as unconfirmed,
    since this implementation cannot say which rule fired)."""
    if answer is None:
        return "fail", True
    if answer not in ("ok", "refused") and answer not in codes:
        return "fail", True  # not one of the 14 codes, not "ok", not "refused": not a valid answer
    if expect == "ok":
        return ("pass", True) if answer == "ok" else ("fail", True)
    if expect == "refused":
        return ("pass", True) if answer != "ok" else ("fail", True)
    # expect is a specific code
    if answer == expect:
        return "pass", True
    if answer == "refused":
        return "pass", False  # refused, correctly, but this implementation cannot say why
    return "fail", True


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--cmd", required=True, help='the program to run, e.g. "java -jar runner.jar"')
    ap.add_argument("--vectors", default=str(DEFAULT_VECTORS), help="directory of vector JSON files")
    ap.add_argument("--expectations", default=None, help="JSON file of per-vector overrides")
    ap.add_argument("--timeout", type=float, default=5.0, help="seconds per vector (default 5)")
    ap.add_argument("--max-output", type=int, default=64 * 1024, help="byte cap on stdout (default 64 KiB)")
    ap.add_argument("--out", default=None, help="write the full results as JSON to this file")
    args = ap.parse_args()

    argv = shlex.split(args.cmd)
    codes = error_codes()
    expectations = {}
    if args.expectations:
        expectations = json.loads(Path(args.expectations).read_text())

    files = sorted(Path(args.vectors).glob("*.json"))
    files = [p for p in files if p.stem != "schema"]
    results = {}
    for path in files:
        stem = path.stem
        if stem in expectations:
            results[stem] = dict(expectations[stem])  # {"status": ..., "reason": ...}
            continue
        doc = json.loads(path.read_text())
        lines, note = run_one(argv, path.read_text(), args.timeout, args.max_output)
        calls = doc["calls"]
        if lines is None or len(lines) != len(calls):
            reason = note or f"expected {len(calls)} line(s), got {len(lines) if lines else 0}"
            results[stem] = {"status": "fail", "reason": reason}
            continue
        verdicts = [score_call(call["expect"], line, codes) for call, line in zip(calls, lines)]
        if all(v == "pass" for v, _ in verdicts):
            exact = all(e for _, e in verdicts)
            results[stem] = {"status": "pass", "exact": exact}
        else:
            bad = next((i for i, (v, _) in enumerate(verdicts) if v == "fail"), 0)
            results[stem] = {"status": "fail",
                             "reason": f"call {bad + 1}: expected {calls[bad]['expect']!r}, got {lines[bad]!r}"}

    counts = {"pass": 0, "fail": 0, "differs_by_design": 0, "not_expressible": 0}
    for r in results.values():
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    unconfirmed = sum(1 for r in results.values() if r.get("status") == "pass" and r.get("exact") is False)

    print(f"{len(files)} vectors: {counts['pass']} pass ({unconfirmed} via a generic refusal, "
          f"not an exact code), {counts['fail']} fail, {counts['differs_by_design']} differ by "
          f"design, {counts['not_expressible']} not expressible")
    for stem in sorted(results):
        r = results[stem]
        if r["status"] == "fail":
            print(f"  FAIL {stem}: {r.get('reason', '')}")
        elif r["status"] == "pass" and r.get("exact") is False:
            print(f"  pass (generic refusal) {stem}")

    if args.out:
        Path(args.out).write_text(json.dumps(results, indent=2, sort_keys=True) + "\n")
    return 0 if counts["fail"] == 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
