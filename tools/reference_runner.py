#!/usr/bin/env python3
"""A reference implementation of tools/run_external.py's protocol, using our OWN verifier.

Reads one vector (JSON) from stdin, prints one line per call: "ok" or one of the 14 error
codes. Used to test the harness itself (tests/test_run_external.py), and as the simplest
possible example of the protocol for someone writing their own runner.
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "src"))

from agent_lineage import ReplayCache, VerificationError, static_allow_list, verify_invocation


def main() -> int:
    doc = json.loads(sys.stdin.read())
    kwargs = {k: doc[k] for k in ("max_depth", "access_token", "require_token_binding") if k in doc}
    if "allowed_identities" in doc:
        kwargs["identity_check"] = static_allow_list(doc["allowed_identities"])
    replay = ReplayCache()
    for call in doc["calls"]:
        try:
            verify_invocation(call["chain"], call["proof"], tool=call["tool"], args=call["args"],
                              trust_anchors=doc["trust_anchors"], audience=doc["audience"],
                              replay=replay, now=doc["now"], **kwargs)
            print("ok")
        except VerificationError as err:
            print(err.code.value)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
