"""DFMEA row CLK1: the system clock can step backward (NTP correction, VM pause/resume,
manual change). `verify_invocation` (and both bindings on top of it) take `now` as a plain
injectable value -- this test uses that same seam to simulate a backward jump without
touching the real OS clock, and confirms: a replay attempt right after the jump is still
refused (by one rule or another -- which one is not the point), and the replay cache's own
state is never corrupted by it (nothing wrongly evicted, nothing double-added, no crash).

DFMEA row CLK2: FIXED. `ReplayCache` used to evict purely on the wall-clock `now` argument
("when <= now"), which assumed `now` only moves forward between calls. A clock that jumps
FORWARD far enough to evict a nonce's cache entry, then steps BACK into that proof's still-
valid window, let the original proof be replayed -- the forward jump was enough to evict on
its own, with no real time having to pass. The fix: eviction is now driven by a MONOTONIC
clock. At insertion, `ReplayCache` records how much longer the entry has left
(`forget_after - now`) and the monotonic reading at that moment; it is only forgotten once
that much real time has actually elapsed. A wall-clock-only forward jump never advances the
monotonic clock, so it can no longer evict anything by itself. See docs/dfmea.md, CLK2, for
the mutation check and the remaining open item (R4: the cache has no memory across a
restart, so a restart is still a gap of its own, unrelated to this one)."""
import pytest

from agent_lineage import issue_delegation, issue_proof
from agent_lineage.errors import VerificationError
from agent_lineage.keys import generate, public_b64
from agent_lineage.verify import ReplayCache, verify_invocation

AUD = "issues-server"


class _FakeMonotonic:
    """A controllable stand-in for time.monotonic(), so a test can simulate real time passing
    (or NOT passing, which is the point of CLK2) without an actual sleep."""
    def __init__(self, start: float = 0.0):
        self._t = start

    def __call__(self) -> float:
        return self._t

    def advance(self, seconds: float) -> None:
        self._t += seconds


def _world():
    user, worker = generate(), generate()
    chain = [issue_delegation(user, issuer="user", delegate="worker", delegate_key=worker,
                              scope=["read_issue"], now=1000, ttl=3600)]
    return user, worker, chain


def test_replay_right_after_a_backward_clock_jump_is_still_refused_and_cache_is_intact():
    user, worker, chain = _world()
    proof = issue_proof(worker, caller="worker", audience=AUD, tool="read_issue",
                        args={"id": 7}, chain=chain, now=1000, ttl=10, nonce="n1")
    replay = ReplayCache()
    anchors = {"user": public_b64(user)}

    verified = verify_invocation(chain, proof, tool="read_issue", args={"id": 7},
                                 trust_anchors=anchors, audience=AUD, replay=replay, now=1000)
    assert verified.nonce == "n1"
    assert ("worker", "n1") in replay.seen
    recorded_forget_after = replay.seen[("worker", "n1")]

    # The clock steps BACKWARD past the proof's own iat.
    with pytest.raises(VerificationError) as exc:
        verify_invocation(chain, proof, tool="read_issue", args={"id": 7},
                          trust_anchors=anchors, audience=AUD, replay=replay, now=500)
    # Whichever rule catches it (not_yet_valid, since iat now looks like it's in the
    # future; or replayed, if some other path reaches the cache first) -- it must refuse,
    # never accept a second time.
    assert exc.value.code.value in ("not_yet_valid", "replayed")

    # The cache entry from the FIRST call must be untouched: not evicted (no real time has
    # passed on the monotonic clock) and not overwritten.
    assert replay.seen[("worker", "n1")] == recorded_forget_after


def test_backward_jump_alone_never_evicts_an_entry_that_still_has_time_left():
    """A separate, unrelated nonce that is NOT yet due for eviction must stay cached even as
    the wall-clock `now` argument jumps backward and forward across multiple calls: eviction
    tracks real (monotonic) time elapsed since insertion, never "whichever `now` we saw
    last". A backward jump, alone, can never evict anything early, because real time cannot
    run backward."""
    clock = _FakeMonotonic()
    replay = ReplayCache(monotonic_clock=clock)
    replay.check_and_add(("worker", "keep-me"), 2000, 1000)   # forget_after=2000, now=1000 -> remaining 1000s
    assert ("worker", "keep-me") in replay.seen

    # The wall clock jumps backward, then forward again, while NO real time passes: the
    # entry must survive both, because it is nowhere near 1000 seconds of real time yet.
    replay.check_and_add(("worker", "other-1"), 2000, 500)
    assert ("worker", "keep-me") in replay.seen
    replay.check_and_add(("worker", "other-2"), 2000, 1500)
    assert ("worker", "keep-me") in replay.seen

    # Even jumping the wall clock all the way to (or past) its wall-clock forget_after does
    # NOT evict it, because this is exactly the CLK2 gap this fix closes: a wall-clock value
    # alone must never be enough.
    replay.check_and_add(("worker", "other-3"), 2000, 2000)
    assert ("worker", "keep-me") in replay.seen


def test_forward_jump_alone_with_real_time_elapsed_still_evicts_correctly():
    """The flip side of the fix: when real (monotonic) time has genuinely elapsed past an
    entry's remaining lifetime, eviction must still happen -- the fix must not turn into "never
    evict". This is the ordinary, legitimate case (a long-lived server, real seconds passing),
    simulated here by advancing the fake monotonic clock itself, not just the wall-clock `now`
    argument."""
    clock = _FakeMonotonic()
    replay = ReplayCache(monotonic_clock=clock)
    replay.check_and_add(("worker", "will-expire"), 1010, 1000)  # remaining = 10s
    assert ("worker", "will-expire") in replay.seen

    clock.advance(9)  # real time has passed, but not quite enough yet
    replay.check_and_add(("someone-else", "x"), 999_999, 1009)
    assert ("worker", "will-expire") in replay.seen

    clock.advance(2)  # now 11 real seconds have elapsed: past the 10s remaining lifetime
    replay.check_and_add(("someone-else", "y"), 999_999, 1020)
    assert ("worker", "will-expire") not in replay.seen


def test_forward_then_backward_jump_no_longer_lets_a_replay_through():
    """The CLK2 scenario itself, now fixed: the wall clock jumps far FORWARD -- enough that
    the OLD, wall-clock-only eviction would have evicted the entry -- and then jumps BACK into
    the original proof's still-valid window. Because no real (monotonic) time actually passed
    during either jump, the entry is never evicted, so the replay is still caught."""
    user, worker, chain = _world()
    proof = issue_proof(worker, caller="worker", audience=AUD, tool="read_issue",
                        args={"id": 7}, chain=chain, now=1000, ttl=10, nonce="n1")
    replay = ReplayCache()  # default monotonic_clock=time.monotonic; these calls run in milliseconds
    anchors = {"user": public_b64(user)}

    verify_invocation(chain, proof, tool="read_issue", args={"id": 7},
                      trust_anchors=anchors, audience=AUD, replay=replay, now=1005)
    assert ("worker", "n1") in replay.seen

    # The wall clock jumps far FORWARD. Under the old design, any call (even for an unrelated
    # nonce) would sweep the cache and evict our entry, since its wall-clock forget-after time
    # had long "passed". Now it must NOT be evicted: no real time has elapsed.
    replay.check_and_add(("someone-else", "unrelated-nonce"), 999_999, 2000)
    assert ("worker", "n1") in replay.seen  # no longer evicted -- this is the fix

    # The clock then jumps BACK into the original proof's still-valid window (iat=1000,
    # exp=1010, well within skew of now=1008) and the same proof is replayed. It is refused,
    # because the entry was never evicted in the first place.
    with pytest.raises(VerificationError) as exc:
        verify_invocation(chain, proof, tool="read_issue", args={"id": 7},
                          trust_anchors=anchors, audience=AUD, replay=replay, now=1008)
    assert exc.value.code.value == "replayed"
