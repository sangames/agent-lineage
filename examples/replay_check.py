"""A proof works once: the same proof sent a second time is refused. Base install only."""
from agent_lineage import (ReplayCache, VerificationError, issue_delegation, issue_proof,
                           verify_invocation)
from agent_lineage.keys import generate, public_b64

user, agent = generate(), generate()
slip = issue_delegation(user, issuer="user", delegate="agent",
                        delegate_key=agent, scope=["read_issue"])
proof = issue_proof(agent, caller="agent", audience="tool-server",
                    tool="read_issue", args={"id": 7}, chain=[slip])
seen = ReplayCache()
for attempt in ("first use", "same proof again"):
    try:
        verify_invocation([slip], proof, tool="read_issue", args={"id": 7},
                          audience="tool-server", replay=seen,
                          trust_anchors={"user": public_b64(user)})
        print(f"{attempt}: accepted")
    except VerificationError as e:
        print(f"{attempt}: refused: {e.code.value}")
