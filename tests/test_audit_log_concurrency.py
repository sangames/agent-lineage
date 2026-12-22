"""DFMEA row AU2: many threads logging audit records at once must never interleave their
writes into a line that is no longer valid JSON on its own. Python's logging module
serializes each handler's emit() call with a lock, so this is really a regression test for
that guarantee (and for safe_audit_write not doing anything that breaks it, such as writing
in two separate calls) -- not something our own code implements, but something worth a
direct test rather than an assumption.
"""
import json
import logging
import threading

from agent_lineage.verify import safe_audit_write

N_THREADS = 50
N_RECORDS_EACH = 20


def test_many_threads_logging_at_once_never_corrupts_a_single_line(caplog):
    logger = logging.getLogger("agent_lineage.audit.concurrency_test")

    def worker(n):
        for i in range(N_RECORDS_EACH):
            safe_audit_write(logger, logging.INFO, {
                "event": "accepted", "worker": n, "i": i,
                "padding": "x" * 200,  # encourage interleaving by making each write slower
            })

    with caplog.at_level(logging.INFO, logger="agent_lineage.audit.concurrency_test"):
        threads = [threading.Thread(target=worker, args=(n,)) for n in range(N_THREADS)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
            assert not t.is_alive(), "a logging thread did not finish"

    records = [r for r in caplog.records if r.name == "agent_lineage.audit.concurrency_test"]
    assert len(records) == N_THREADS * N_RECORDS_EACH

    seen = set()
    for r in records:
        line = r.getMessage()
        assert "\n" not in line and "\r" not in line
        parsed = json.loads(line)  # must parse as a single, complete JSON object on its own
        assert parsed["event"] == "accepted"
        seen.add((parsed["worker"], parsed["i"]))
    assert len(seen) == N_THREADS * N_RECORDS_EACH, "some records were lost or duplicated"
