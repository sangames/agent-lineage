"""Identity checks: an optional hook that decides whether a delegate is a party we know.

Signatures prove WHO signed a slip, not whether the person or agent being handed power is one we
want. `identity_check(sub, cnf) -> bool` is called for every link of a chain with the delegate's
name (`sub`) and public key (`cnf`). It must return exactly True to let the link through.

This file ships one example, a fixed allow-list. A real deployment might look names up in a
directory or a certificate store instead.
"""
from __future__ import annotations

from typing import Callable, Mapping


def static_allow_list(allowed: Mapping[str, str]) -> Callable[[str, str], bool]:
    """Allow a link only if its delegate's name is listed WITH exactly that public key.

        check = static_allow_list({"orchestrator": "<b64u key>", "worker": "<b64u key>"})
        verify_invocation(..., identity_check=check)
    """
    snapshot = dict(allowed)  # a later change to the caller's dict must not widen the list
    if not all(type(k) is str and type(v) is str for k, v in snapshot.items()):
        raise ValueError("an allow-list maps names (strings) to public keys (strings)")

    def check(sub: str, cnf: str) -> bool:
        return sub in snapshot and snapshot[sub] == cnf

    return check
