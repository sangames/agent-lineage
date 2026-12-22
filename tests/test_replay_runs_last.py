"""The replay check (`replay.check_and_add`, verify.py's last line before returning Verified)
runs after every other check. These two tests prove the two things that follows from: a call
refused for any other reason never consumes its nonce, and a call whose proof is not validly
signed by the real delegate can never add an entry either. See docs/design-notes.md, "Why the
replay check runs last"."""
import pytest

from agent_lineage import ErrorCode, ReplayCache, VerificationError, issue_proof, verify_invocation
from agent_lineage.keys import generate, public_b64
from agent_lineage import issue_delegation

NOW = 1_800_000_000
AUD = "issues-server"


@pytest.fixture
def w():
    """root(user) -> orchestrator -> worker. Worker may call only 'read_issue'."""
    user, orch, worker, mallory = generate(), generate(), generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="orch", delegate_key=orch,
                          scope=["read_issue", "post_comment"], ttl=3600, now=NOW)
    l1 = issue_delegation(orch, issuer="orch", delegate="worker", delegate_key=worker,
                          scope=["read_issue"], ttl=1800, prev=l0, now=NOW)
    return dict(user=user, orch=orch, worker=worker, mallory=mallory, l0=l0, l1=l1,
                anchors={"user": public_b64(user)})


def test_refused_call_leaves_its_nonce_unused(w):
    """A call refused for a reason that has nothing to do with replay (here, a tool outside
    scope) must never reach replay.check_and_add -- so the same nonce must still work on a
    later, in-scope call."""
    replay = ReplayCache()
    chain = [w["l0"], w["l1"]]
    bad_proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool="delete_repo",
                            args={"id": 7}, chain=chain, now=NOW, nonce="shared-nonce")
    with pytest.raises(VerificationError) as e:
        verify_invocation(chain, bad_proof, tool="delete_repo", args={"id": 7},
                         audience=AUD, trust_anchors=w["anchors"], now=NOW, replay=replay)
    assert e.value.code is ErrorCode.TOOL_NOT_IN_SCOPE

    good_proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue",
                             args={"id": 7}, chain=chain, now=NOW, nonce="shared-nonce")
    v = verify_invocation(chain, good_proof, tool="read_issue", args={"id": 7},
                          audience=AUD, trust_anchors=w["anchors"], now=NOW, replay=replay)
    assert v.caller == "worker"


def test_a_forged_proof_cannot_add_an_entry_to_the_replay_cache(w):
    """A proof claiming to be from "worker" but actually signed by a different key (mallory's)
    fails signature verification before replay.check_and_add ever runs -- so the same nonce
    must still work once a genuinely worker-signed proof uses it."""
    replay = ReplayCache()
    chain = [w["l0"], w["l1"]]
    forged_proof = issue_proof(w["mallory"], caller="worker", audience=AUD, tool="read_issue",
                               args={"id": 7}, chain=chain, now=NOW, nonce="shared-nonce-2")
    with pytest.raises(VerificationError) as e:
        verify_invocation(chain, forged_proof, tool="read_issue", args={"id": 7},
                         audience=AUD, trust_anchors=w["anchors"], now=NOW, replay=replay)
    assert e.value.code is ErrorCode.BAD_SIGNATURE

    real_proof = issue_proof(w["worker"], caller="worker", audience=AUD, tool="read_issue",
                             args={"id": 7}, chain=chain, now=NOW, nonce="shared-nonce-2")
    v = verify_invocation(chain, real_proof, tool="read_issue", args={"id": 7},
                          audience=AUD, trust_anchors=w["anchors"], now=NOW, replay=replay)
    assert v.caller == "worker"
