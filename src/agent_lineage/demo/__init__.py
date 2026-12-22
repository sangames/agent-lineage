"""python -m agent_lineage.demo

A deterministic, offline, no-API-key walk through what this verifier actually allows and
actually refuses, narrated in plain English. Every scene runs the real checks (the real
`verify_invocation`, the real `ProvenanceGuard`/`ProvenanceInterceptor`, a real in-process or
127.0.0.1 server where a scene says "over HTTP" or "over gRPC") against a fixed, scripted
world -- no network beyond localhost, no wall-clock dependence (every chain and proof is
signed and checked at the same fixed `NOW`).

Exit code 0 only if every expected acceptance and every expected refusal in RESULTS actually
happened; the summary at the end is built from that same list, not typed separately.

This package is one file per concern because the whole thing passed ~400 lines as a single
module: shared state and helpers here, scenes (a)-(d) in `scenes.py`, the real-transport
scenes (e) in `transports.py`, and orchestration in `__main__.py` (so `python -m
agent_lineage.demo` still runs it).
"""
from __future__ import annotations

import logging

from agent_lineage import ErrorCode, VerificationError

NOW = 1_800_000_000  # demo-only shortcut: a frozen clock, so every chain/proof check is reproducible
AUD = "issues-server"
RESULTS: list[tuple[str, bool]] = []


def say(line: str = "") -> None:
    print(line)


def check(label: str, passed: bool) -> None:
    RESULTS.append((label, passed))
    say(f"  [{'ok' if passed else 'FAIL'}] {label}")


def accepted(label: str, fn) -> None:
    try:
        fn()
    except VerificationError as exc:
        say(f"    unexpectedly refused: {exc.code.value}")
        check(label, False)
    else:
        check(label, True)


def refused_as(label: str, fn, expected_code: ErrorCode) -> None:
    try:
        fn()
    except VerificationError as exc:
        say(f"    refused: {exc.code.value}")
        check(label, exc.code is expected_code)
    else:
        check(label, False)


def skip(label: str, require_all: bool, reason: str) -> None:
    """A scene that needs an optional extra not installed here. Not a failure by default --
    with --require-all it is one, so a gap can't silently hide from CI or a launch rehearsal."""
    say(f"    skipped: {reason}")
    if require_all:
        check(label, False)
    else:
        say(f"  [skip] {label}")


def observe(label: str, true_by_construction: bool) -> None:
    """Prints an informational observation -- not in RESULTS, never affects the exit code.
    Use this only for something that holds by construction (true because of how the demo's
    own code is written, not because the verifier was exercised and might have failed), so
    it is never confused with an actual pass/fail check."""
    say(f"  [info] {label}: {'holds' if true_by_construction else 'does not hold'}")


def summary() -> int:
    """Prints the pass/fail summary built from RESULTS, and returns the process exit code:
    0 only if every check in RESULTS passed. Pulled out of __main__.main() so it can be unit
    tested directly (see tests/test_demo.py) without running the whole demo as a subprocess."""
    say("\n=== summary ===")
    failed = [label for label, ok in RESULTS if not ok]
    say(f"{len(RESULTS) - len(failed)}/{len(RESULTS)} checks passed.")
    if failed:
        say("Failed: " + ", ".join(failed))
    return 0 if not failed else 1


class CapturingHandler(logging.Handler):
    def __init__(self):
        super().__init__()
        self.lines: list[str] = []

    def emit(self, record):
        self.lines.append(record.getMessage())
