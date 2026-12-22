"""Ed25519 helpers. Public keys travel as base64url raw bytes."""
import base64
import re

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from nacl.bindings import crypto_core_ed25519_is_valid_point


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def generate() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def public_b64(private: Ed25519PrivateKey) -> str:
    raw = private.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return b64u(raw)


_B64U_ALPHABET = re.compile(r"[A-Za-z0-9_-]+")


def b64u_decode_strict(text: str) -> bytes:
    """Decode base64url or raise ValueError. Python's urlsafe_b64decode quietly throws away
    characters outside the alphabet and accepts '+' and '/' as aliases of '-' and '_', so two
    different strings could name the same key. Here only A-Z a-z 0-9 - _ are allowed, with no
    padding, and the text must be the canonical encoding of the bytes it decodes to."""
    if not isinstance(text, str) or not _B64U_ALPHABET.fullmatch(text):
        raise ValueError("not unpadded base64url")
    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    if b64u(raw) != text:
        raise ValueError("not canonical base64url")
    return raw


def public_from_b64(text: str) -> Ed25519PublicKey:
    """Strict: exactly 32 bytes of unpadded base64url that libsodium accepts as a public key,
    else ValueError.

    Weak keys are refused by libsodium, not by code of ours (rule: no custom crypto).
    `crypto_core_ed25519_is_valid_point` says no to a key that is: not a point on the curve,
    written in a non-canonical way, of small order (such as all zeros or the identity point), or
    a point with a torsion component (a "mixed-order" point). The last one is stricter than plain
    RFC 8032 verification, which accepts such keys; we follow libsodium and refuse them."""
    raw = b64u_decode_strict(text)
    if len(raw) != 32:
        raise ValueError("an Ed25519 public key is 32 bytes")
    if not crypto_core_ed25519_is_valid_point(raw):
        raise ValueError("not a valid Ed25519 public key (libsodium crypto_core_ed25519_is_valid_point)")
    return Ed25519PublicKey.from_public_bytes(raw)
