"""Scenes (a)-(d): no network, no real transport (see transports.py for (e))."""
from __future__ import annotations

import logging

from mcp import Client
from mcp.server.mcpserver import Context, MCPServer

from agent_lineage import (ErrorCode, VerificationError, issue_delegation, issue_proof,
                           static_allow_list, verify_invocation)
from agent_lineage.keys import generate, public_b64
from agent_lineage.mcp_binding import ProvenanceGuard, provenance_meta

from . import AUD, NOW, CapturingHandler, accepted, check, refused_as, say

# Demo-only shortcut, scenes (a), (c) and (d): none of the verify_invocation calls below pass
# a `replay=` cache, so replay (the `replayed` error code) is never exercised in this file --
# on purpose, to keep each call isolated to the one property it is meant to show.

# --------------------------------------------------------------------- (a) an honest chain ---


def scene_a():
    say("\n=== (a) An honest chain ===")
    say("root 'user' delegates to 'orch', who delegates a narrower slip to 'worker'.")
    user, orch, worker = generate(), generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="orch", delegate_key=orch,
                          scope=["read_issue", "post_comment"], now=NOW)
    l1 = issue_delegation(orch, issuer="orch", delegate="worker", delegate_key=worker,
                          scope=["read_issue"], ttl=1800, prev=l0, now=NOW)
    chain = [l0, l1]
    anchors = {"user": public_b64(user)}
    proof = issue_proof(worker, caller="worker", audience=AUD, tool="read_issue",
                        args={"id": 7}, chain=chain, now=NOW)
    say("worker calls read_issue(id=7), the one tool its own slip actually grants.")
    accepted("(a) honest chain, in-scope call is accepted",
             lambda: verify_invocation(chain, proof, tool="read_issue", args={"id": 7},
                                       audience=AUD, trust_anchors=anchors, now=NOW))
    return dict(user=user, orch=orch, worker=worker, l0=l0, l1=l1, chain=chain, anchors=anchors)


# ---------------------------------------------------------------- (b) confused deputy ---

async def scene_b():
    say("\n=== (b) Confused deputy ===")
    say("Something (a prompt injection, a bug) makes 'worker' try delete_repo -- a tool its")
    say("own slip never granted, even though orch's own slip would allow it.")
    user, orch, worker = generate(), generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="orch", delegate_key=orch,
                          scope=["read_issue", "delete_repo"], now=NOW)
    l1 = issue_delegation(orch, issuer="orch", delegate="worker", delegate_key=worker,
                          scope=["read_issue"], ttl=1800, prev=l0, now=NOW)
    chain = [l0, l1]
    guard = ProvenanceGuard(trust_anchors={"user": public_b64(user)}, audience=AUD,
                            clock=lambda: NOW)
    server = MCPServer("demo-issues")

    @server.tool()
    @guard.require
    async def delete_repo(name: str, ctx: Context) -> str:
        return "deleted"  # must never run

    handler = CapturingHandler()
    audit = logging.getLogger("agent_lineage.audit")
    audit.addHandler(handler)
    audit.setLevel(logging.INFO)
    try:
        args = {"name": "prod"}
        proof = issue_proof(worker, caller="worker", audience=AUD, tool="delete_repo",
                            args=args, chain=chain, now=NOW)
        async with Client(server) as c:
            r = await c.call_tool("delete_repo", args, meta=provenance_meta(chain, proof))
        text = r.content[0].text
        say(f"    refused: {text}")
        if handler.lines:
            say(f"    audit line: {handler.lines[-1]}")
        check("(b) confused deputy refused as tool_not_in_scope",
              r.is_error and "tool_not_in_scope" in text)
    finally:
        audit.removeHandler(handler)


# ---------------------------------------------------------- (c) a mutating proof, in order ---

def scene_c(world):
    say("\n=== (c) A mutating proof, in sequence ===")
    chain, anchors, worker = world["chain"], world["anchors"], world["worker"]

    say("1. A normal call.")
    p1 = issue_proof(worker, caller="worker", audience=AUD, tool="read_issue",
                     args={"id": 7}, chain=chain, nonce="demo-1", now=NOW)
    accepted("(c.1) normal call accepted",
             lambda: verify_invocation(chain, p1, tool="read_issue", args={"id": 7},
                                       audience=AUD, trust_anchors=anchors, now=NOW))

    say("2. The same proof, sent again with different arguments.")
    refused_as("(c.2) changed args refused", lambda: verify_invocation(
        chain, p1, tool="read_issue", args={"id": 8}, audience=AUD,
        trust_anchors=anchors, now=NOW), ErrorCode.PROOF_NOT_BOUND)

    say("3. The same proof, pointed at a different tool.")
    refused_as("(c.3) same proof on a different tool refused", lambda: verify_invocation(
        chain, p1, tool="post_comment", args={"id": 7}, audience=AUD,
        trust_anchors=anchors, now=NOW), ErrorCode.PROOF_NOT_BOUND)

    say("4. A fresh proof, new nonce, for a tool outside the worker's own scope.")
    p2 = issue_proof(worker, caller="worker", audience=AUD, tool="delete_repo",
                     args={"name": "prod"}, chain=chain, nonce="demo-2", now=NOW)
    refused_as("(c.4) fresh proof outside scope refused", lambda: verify_invocation(
        chain, p2, tool="delete_repo", args={"name": "prod"}, audience=AUD,
        trust_anchors=anchors, now=NOW), ErrorCode.TOOL_NOT_IN_SCOPE)

    say("5. A re-delegation that hands the next agent a wider scope than it was given.")
    worker2 = generate()
    l1_wide = issue_delegation(world["orch"], issuer="orch", delegate="worker2",
                               delegate_key=worker2, scope=["read_issue", "delete_repo"],
                               ttl=1800, prev=world["l0"], now=NOW)
    wide_chain = [world["l0"], l1_wide]
    p3 = issue_proof(worker2, caller="worker2", audience=AUD, tool="read_issue",
                     args={"id": 7}, chain=wide_chain, nonce="demo-3", now=NOW)
    refused_as("(c.5) wider re-delegation refused", lambda: verify_invocation(
        wide_chain, p3, tool="read_issue", args={"id": 7}, audience=AUD,
        trust_anchors=anchors, now=NOW), ErrorCode.SCOPE_WIDENED)

    say("6. A call made after its proof has expired.")
    p4 = issue_proof(worker, caller="worker", audience=AUD, tool="read_issue",
                     args={"id": 7}, chain=chain, nonce="demo-4", now=NOW)
    refused_as("(c.6) expired proof refused", lambda: verify_invocation(
        chain, p4, tool="read_issue", args={"id": 7}, audience=AUD,
        trust_anchors=anchors, now=NOW + 1000), ErrorCode.EXPIRED)


# --------------------------------- (d) a rogue agent, and a refused scope-pooling attempt ---

def scene_d():
    say("\n=== (d) A rogue agent, and a refused scope-pooling attempt ===")
    say("'mallory' gets a validly-signed slip from a real agent 'orch', but is not on our own")
    say("roster of agents we actually trust to receive power (identity_check).")
    user, orch, mallory = generate(), generate(), generate()
    l0 = issue_delegation(user, issuer="user", delegate="orch", delegate_key=orch,
                          scope=["read_issue"], now=NOW)
    l1 = issue_delegation(orch, issuer="orch", delegate="mallory", delegate_key=mallory,
                          scope=["read_issue"], ttl=1800, prev=l0, now=NOW)
    chain = [l0, l1]
    anchors = {"user": public_b64(user)}
    proof = issue_proof(mallory, caller="mallory", audience=AUD, tool="read_issue",
                        args={"id": 7}, chain=chain, now=NOW)
    roster = static_allow_list({"orch": public_b64(orch)})  # mallory deliberately left off
    try:
        verify_invocation(chain, proof, tool="read_issue", args={"id": 7}, audience=AUD,
                          trust_anchors=anchors, now=NOW, identity_check=roster)
    except VerificationError as exc:
        say(f"    refused: {exc.code.value} (via identity_check -- mallory is not on the")
        say("     roster, which is a different reason than a forged or broken signature chain)")
        check("(d.1) rogue agent refused", exc.code is ErrorCode.WRONG_SIGNER)
    else:
        check("(d.1) rogue agent refused", False)

    say("\nFor contrast: the same chain, same signatures, with no identity_check configured.")
    accepted("(d.2) same chain accepted once identity_check is not configured",
             lambda: verify_invocation(chain, proof, tool="read_issue", args={"id": 7},
                                       audience=AUD, trust_anchors=anchors, now=NOW))
    say("    accepted -- mallory really was delegated to; the slip itself is not forged.")

    say("\nTwo agents, 'orch' and 'helper', each legitimately delegated by 'user' on their own")
    say("slip. 'worker2' (delegated by 'orch') tries to claim a scope only 'helper' ever had.")
    helper = generate()
    issue_delegation(user, issuer="user", delegate="helper", delegate_key=helper,
                     scope=["post_comment"], now=NOW)  # the sibling chain worker2 is borrowing from
    worker2 = generate()
    l1_pool = issue_delegation(orch, issuer="orch", delegate="worker2", delegate_key=worker2,
                               scope=["read_issue", "post_comment"], ttl=1800, prev=l0, now=NOW)
    pooled_chain = [l0, l1_pool]
    p_pool = issue_proof(worker2, caller="worker2", audience=AUD, tool="post_comment",
                         args={"id": 7}, chain=pooled_chain, now=NOW)
    try:
        verify_invocation(pooled_chain, p_pool, tool="post_comment", args={"id": 7},
                          audience=AUD, trust_anchors=anchors, now=NOW)
    except VerificationError as exc:
        say(f"    refused: {exc.code.value} (the ordinary scope-narrowing check: 'orch' never")
        say("     had post_comment itself, wherever worker2's slip claims it came from)")
        check("(d.3) scope pooled from a sibling chain refused", exc.code is ErrorCode.SCOPE_WIDENED)
    else:
        check("(d.3) scope pooled from a sibling chain refused", False)
