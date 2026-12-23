"""The chain drawn in docs/assets/chain.svg: user, orch, worker, with slip #2 narrower than
slip #1. The animation shows delete_repo REFUSED and read_issue ALLOWED on these slips."""
import pytest

from agent_lineage import (ErrorCode, VerificationError, issue_delegation, issue_proof,
                           verify_invocation)
from agent_lineage.keys import generate, public_b64

NOW = 1_800_000_000
SLIP_1 = ["read_issue", "delete_repo"]
SLIP_2 = ["read_issue"]


def _verify(tool, args):
    """The worker signs a request for one tool; the verifier checks it against both slips."""
    user, orch, worker = generate(), generate(), generate()
    slip_1 = issue_delegation(user, issuer="user", delegate="orch", delegate_key=orch,
                              scope=SLIP_1, now=NOW)
    slip_2 = issue_delegation(orch, issuer="orch", delegate="worker", delegate_key=worker,
                              scope=SLIP_2, ttl=1800, prev=slip_1, now=NOW)
    chain = [slip_1, slip_2]
    proof = issue_proof(worker, caller="worker", audience="issues-server", tool=tool,
                        args=args, chain=chain, now=NOW)
    return verify_invocation(chain, proof, tool=tool, args=args, audience="issues-server",
                             trust_anchors={"user": public_b64(user)}, now=NOW)


def test_delete_repo_is_refused_as_tool_not_in_scope():
    assert set(SLIP_2) < set(SLIP_1) and "delete_repo" in set(SLIP_1) - set(SLIP_2)
    with pytest.raises(VerificationError) as refused:
        _verify("delete_repo", {"name": "prod"})
    assert refused.value.code is ErrorCode.TOOL_NOT_IN_SCOPE


def test_read_issue_is_accepted_on_the_same_slips():
    verified = _verify("read_issue", {"id": 7})
    assert (verified.tool, verified.caller, verified.root) == ("read_issue", "worker", "user")
