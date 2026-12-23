# Limits

[Back to the README](../README.md)

What this release does not do. Each is stated so a deployer can plan around it.

## What this does not do

- **Restart loses replay memory.** The replay cache lives in one process's memory; a proof
  "replayed" just before a restart can succeed again right after. A shared, persistent
  replay store is on the roadmap.
- **A fooled agent making an allowed call is still allowed.** Signatures prove who signed
  what, not whether an agent's own intent was manipulated (a prompt injection, for example).
  Concretely: an agent holding a slip that grants `read_issue` and `post_comment` reads a
  ticket whose text carries a hidden instruction, and is tricked into calling `read_issue`
  on a different, private ticket, then `post_comment` to paste that private ticket's
  contents as a public comment -- both calls are inside what the slip allows, so v0.1
  accepts them; this project does not second-guess a call the chain really does grant.
  Limiting what a granted tool may be called with, not just which tool, is a separate
  planned v0.2 item, "argument limits" (`docs/ROADMAP.md`). v0.1 also does not track where
  the data behind a call came from -- whether an argument or a decision was shaped by an
  earlier tool result or memory write is invisible to the verifier. Signed data provenance
  for exactly that is a planned v0.2 item too (`docs/ROADMAP.md`, "Data provenance").
- **The transport itself is the deployer's job.** TLS, which sockets a process may open, and
  confidentiality of the token on the wire are all out of scope; this project checks what a
  slip and a proof say, not how safely they travelled to get here.
- **No revocation yet.** The only brake on a stolen delegate key is a short lifetime, not a
  way to say "this key is no longer good" before it expires.
- **Not independently audited.** Early release (v0.1): interfaces may change in later versions. The code is
  AI-assisted (Claude Code) and maintainer-reviewed, not externally audited.
- **Changed in 0.1.1:** an MCP call that sends `"arguments": null` is now refused as `malformed`.
  Leave the key out, or send `{}`.
- **Key management is not included.** The key helpers in `keys.py` exist for tests and the
  demo. In production, keep signing keys in a proper key management service or hardware
  module, and protect them like any other credential.
- **Collusion between agents already in the chain** is out of scope (see [Not goals](overview.md#not-goals));
  tracked on the roadmap (`docs/ROADMAP.md`, "Collusion and fake helper agents").
- See `docs/threat-model.md` for the full list, including what each boundary means in
  practice, and `docs/ROADMAP.md` for what is planned (not promised) past this.

## Edge cases: the MCP and gRPC bindings, and two chain rules

- **gRPC uses up the nonce first.** A call is logged as accepted and its nonce used before the
  request is decoded, so a request that then fails to decode cannot be retried with that proof.
- **gRPC does not read an `Authorization: Bearer` header** for token binding; the MCP guard does.
- **The MCP guard finds no token** in a non-Bearer or empty `Authorization` header, and reads only
  the first such header. With `require_token_binding` off and no `access_token` set, `ath` is
  then not checked.
- **Unknown gRPC methods** get `UNIMPLEMENTED` and no audit record.
- **One public key may appear under two agent names** in a chain; the no-repeat rule is on names.
- **`identity_check` is not called on the root issuer**, only on each delegate.
