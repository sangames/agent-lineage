"""Trust anchors: the roots a server trusts, with key rotation and a ceiling on what they may grant.

A trust anchor is a name we already trust, such as "user", plus the public key(s) that name signs
with. Config form (the old form {"user": "<b64u public key>"} is still accepted):

    {"user": {"keys": [{"key": "<b64u>", "not_after": 1900000000},   # an old key, until this time
                       {"key": "<b64u>"}],                            # the new key, no end date
              "max_scope": ["read_issue", "post_comment"]}}           # the most the root may grant

- keys: one or more public keys. A key whose `not_after` has passed is no longer trusted, so
  rotating a key means adding the new one and letting the old one expire.
- max_scope: a ceiling on the ROOT link's scope, like X.509 name constraints. Exact names; "*" is
  not a wildcard.

A bad entry is a configuration mistake, so it is refused loudly: `load_trust_anchors` raises
AnchorConfigError at startup. Unknown field names are refused too, because a typo such as
"max_scopes" would otherwise silently switch a safety limit off.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, Mapping, Optional, Tuple

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .keys import public_from_b64

_ANCHOR_FIELDS = frozenset({"keys", "max_scope"})
_KEY_FIELDS = frozenset({"key", "not_after"})


class AnchorConfigError(ValueError):
    """A trust anchor entry is not usable. Raised at startup by load_trust_anchors."""


@dataclass(frozen=True)
class AnchorKey:
    key: Ed25519PublicKey
    not_after: Optional[int]  # None = never expires; otherwise untrusted once not_after <= now

    def live(self, now: int) -> bool:
        return self.not_after is None or self.not_after > now


@dataclass(frozen=True)
class Anchor:
    keys: Tuple[AnchorKey, ...]
    max_scope: Optional[frozenset]  # None = no ceiling


def _unknown(fields, allowed) -> list:
    return sorted(repr(name) for name in fields if name not in allowed)


def parse_anchor(entry: Any) -> Anchor:
    """Turn one config entry into an Anchor. Raises ValueError (AnchorConfigError) if unusable."""
    if isinstance(entry, Anchor):
        return entry
    if type(entry) is str:  # the old form: just one key, no end date, no ceiling
        try:
            return Anchor((AnchorKey(public_from_b64(entry), None),), None)
        except ValueError as exc:
            raise AnchorConfigError(str(exc)) from None
    if type(entry) is not dict:
        raise AnchorConfigError("an anchor is a key string or an object with `keys`")
    bad = _unknown(entry, _ANCHOR_FIELDS)
    if bad:
        raise AnchorConfigError(f"unknown field(s) {', '.join(bad)} (allowed: keys, max_scope)")
    keys = entry.get("keys")
    if type(keys) is not list or not keys:
        raise AnchorConfigError("`keys` must be a non-empty list")
    parsed = []
    for n, item in enumerate(keys):
        if type(item) is not dict:
            raise AnchorConfigError(f"keys[{n}] must be an object with `key`")
        bad = _unknown(item, _KEY_FIELDS)
        if bad:
            raise AnchorConfigError(f"keys[{n}]: unknown field(s) {', '.join(bad)} (allowed: key, not_after)")
        try:
            key = public_from_b64(item.get("key"))
        except ValueError as exc:
            raise AnchorConfigError(f"keys[{n}]: {exc}") from None
        not_after = item.get("not_after")
        if "not_after" in item and type(not_after) is not int:
            raise AnchorConfigError(f"keys[{n}]: not_after must be an integer (seconds)")
        parsed.append(AnchorKey(key, not_after))
    max_scope = None
    if "max_scope" in entry:
        scope = entry["max_scope"]
        if type(scope) is not list or not all(type(t) is str for t in scope):
            raise AnchorConfigError("max_scope must be a list of strings")
        max_scope = frozenset(scope)
    return Anchor(tuple(parsed), max_scope)


def load_trust_anchors(config: Mapping[str, Any]) -> Dict[str, Anchor]:
    """Check EVERY entry now, at startup, and raise AnchorConfigError on the first bad one.
    (verify_invocation also checks an entry when a chain uses it; this is the early warning.)"""
    if not isinstance(config, Mapping):
        raise AnchorConfigError("trust anchors must be a mapping of name -> entry")
    loaded: Dict[str, Anchor] = {}
    for name, entry in config.items():
        if type(name) is not str:
            raise AnchorConfigError(f"trust anchor name {name!r} must be a string")
        try:
            loaded[name] = parse_anchor(entry)
        except ValueError as exc:
            raise AnchorConfigError(f"trust anchor {name!r}: {exc}") from None
    return loaded
