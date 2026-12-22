"""DFMEA row: ReplayCache.check_and_add had no lock. Two threads racing on the SAME
(signer, nonce) key could both observe "not seen" before either recorded it, so both would
be told "not a replay" -- the same proof accepted twice. This test forces that exact
interleaving deterministically, via `ReplayCache._between_check_and_add`, a no-op hook the
real method calls between its check and its add purely so a test can rendezvous there --
so this fails every run without the lock, not just occasionally under unlucky scheduling.

A lock only protects one process: a shared replay store across multiple server replicas is
a separate problem, out of scope here (see docs/ROADMAP.md).
"""
import threading

from agent_lineage.verify import ReplayCache


def test_concurrent_replay_of_the_same_nonce_cannot_both_succeed(monkeypatch):
    barrier = threading.Barrier(2, timeout=2)

    def rendezvous(self):
        try:
            barrier.wait()
        except threading.BrokenBarrierError:
            pass  # the lock serialized us: the other thread never got here concurrently

    monkeypatch.setattr(ReplayCache, "_between_check_and_add", rendezvous, raising=True)

    cache = ReplayCache()
    results = [None, None]

    def run(i):
        results[i] = cache.check_and_add(("worker", "same-nonce"), 1000, 0)

    t0 = threading.Thread(target=run, args=(0,))
    t1 = threading.Thread(target=run, args=(1,))
    t0.start()
    t1.start()
    t0.join(timeout=5)
    t1.join(timeout=5)

    assert not t0.is_alive() and not t1.is_alive(), (
        "a thread did not finish within its join timeout -- the result below cannot be "
        "trusted; this points at a hang, not just a race")
    assert None not in results, "a thread finished without recording its result"

    # The bug this guards against: BOTH calls told "not a replay" (True means "not a
    # replay; go ahead and treat this call as new"). With the lock, the second thread
    # cannot even enter check_and_add's body -- let alone reach the rendezvous -- until the
    # first has already recorded the key and released the lock, so exactly one call must
    # return True (the first to run) and the other False (correctly told "already seen").
    assert sorted(results) == [False, True], (
        f"replay cache did not serialize the two calls correctly: {results}")
