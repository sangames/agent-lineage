"""DFMEA row: writing an audit record used to call `json.dumps(record, ...)` as an argument
expression BEFORE the logging call even started -- so a record that somehow is not
JSON-serializable, or a broken/full-disk handler, would raise straight out of the audit
step and crash the request, regardless of whether verification itself had already decided
to accept or refuse the call. `safe_audit_write` (verify.py) now wraps that whole step: any
failure falls back to a minimal record (event + error code only, never args or tokens), and
if even that fails, gives up silently rather than propagate.

"No audit record, no call" as a deployer option (fail closed on a broken audit pipeline,
rather than merely losing the record) is a v0.2 policy decision -- see docs/ROADMAP.md.
"""
import json
import logging

import pytest

from agent_lineage.verify import safe_audit_write


def test_unserializable_record_falls_back_instead_of_raising(caplog):
    logger = logging.getLogger("agent_lineage.audit")
    record = {"event": "refused", "error": "malformed", "oops": object()}  # not JSON-safe
    with caplog.at_level(logging.WARNING, logger="agent_lineage.audit"):
        safe_audit_write(logger, logging.WARNING, record)  # must not raise
    assert len(caplog.records) == 1
    fallback = json.loads(caplog.records[0].message)
    assert fallback == {"event": "refused", "error": "malformed"}


def test_broken_handler_is_swallowed_not_propagated(monkeypatch, caplog):
    """Simulates a full disk / broken handler: the logger's own .log() raises on the first
    (real-record) attempt. The fallback attempt must still be tried; if that ALSO fails,
    safe_audit_write gives up silently rather than crash the call."""
    logger = logging.getLogger("agent_lineage.audit")
    calls = []

    def always_raises(*a, **kw):
        calls.append(1)
        raise OSError("disk full")

    monkeypatch.setattr(logger, "log", always_raises)
    record = {"event": "accepted", "root": "user", "chain": ["user", "worker"],
              "caller": "worker", "tool": "read_issue", "aud": "issues-server",
              "nonce": "n1", "time": 1234}
    safe_audit_write(logger, logging.INFO, record)  # must not raise
    assert len(calls) == 2  # tried the real record, then the fallback, then gave up


def test_verification_result_is_unaffected_by_an_audit_write_failure(monkeypatch, caplog):
    """The concrete scenario this guards against: a refused MCP call must still raise
    VerificationError with the right code even if writing its audit record blows up."""
    import time

    from agent_lineage import issue_delegation, issue_proof
    from agent_lineage.errors import VerificationError
    from agent_lineage.keys import generate, public_b64
    from agent_lineage.mcp_binding import ProvenanceGuard

    user, worker = generate(), generate()
    chain = [issue_delegation(user, issuer="user", delegate="worker", delegate_key=worker,
                              scope=["read_issue"])]
    proof = issue_proof(worker, caller="worker", audience="wrong-server", tool="read_issue",
                        args={"id": 7}, chain=chain)
    guard = ProvenanceGuard(trust_anchors={"user": public_b64(user)}, audience="issues-server")

    class FakeRequestContext:
        meta = {"agent-lineage/provenance": {"chain": chain, "proof": proof}}
        params = None

    class FakeCtx:
        headers = None
        request_context = FakeRequestContext()

    def always_raises(*a, **kw):
        raise OSError("disk full")

    monkeypatch.setattr(logging.getLogger("agent_lineage.audit"), "log", always_raises)

    with pytest.raises(VerificationError) as exc:
        guard.check(FakeCtx(), "read_issue", {"id": 7})
    assert exc.value.code.value == "wrong_audience"
