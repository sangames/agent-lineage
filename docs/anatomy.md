# Slip and proof anatomy

[Back to the README](../README.md)

What the two signed objects are.

## A slip

A slip is a JWS compact token: three base64url parts joined by dots -- `header.payload.signature`.
An Ed25519 signature is 64 bytes, which is always 86 characters of unpadded base64url. From a
real slip, issued like the one in the README's first snippet:

<!-- readme-example-slip-anatomy:start -->
```python
from agent_lineage import issue_delegation
from agent_lineage.keys import generate

user, agent = generate(), generate()
slip = issue_delegation(user, issuer="user", delegate="agent", delegate_key=agent,
                        scope=["read_issue"], now=1700000000)
header_b64, payload_b64, sig_b64 = slip.split(".")
print(f"{header_b64}\n.\n{payload_b64[:40]}...\n.\n{sig_b64}")
print("signature length:", len(sig_b64), "characters")
```
<!-- readme-example-slip-anatomy:end -->

```
eyJhbGciOiJFZERTQSIsInR5cCI6ImFsLWRlbGVnYXRpb24rand0In0
.
eyJpc3MiOiJ1c2VyIiwic3ViIjoiYWdlbnQiLCJjbmYiOiJBWlBYc...
.
m6CnX8tFegh5xz8UtRsNfVCYYk5qVRiNM23z6lvPtiQ70kjtcwPVND6qSi_womYrTjA4yPher1ZQvtc2loqOBw
```

- Part 1 (header, decoded): `{"alg": "EdDSA", "typ": "al-delegation+jwt"}`.
- Part 2 (payload, decoded, truncated above): `{"iss": "user", "sub": "agent", "cnf":
  "<agent's public key>", "scope": ["read_issue"], "iat": ..., "exp": ...}`.
- Part 3: the 86-character signature, over parts 1 and 2 together.

## A proof

- **proof** (invocation proof): the signed request itself -- "I am using this chain to call
  this tool, with these exact arguments, right now."
