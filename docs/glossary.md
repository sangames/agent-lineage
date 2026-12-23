# Glossary

[Back to the README](../README.md)

The terms used across the README and these pages.

- **slip** (delegation record): a signed note saying who may act, and the one thing they are
  allowed to do -- narrower than the slip before it.
- **issuer**: whoever signs and hands over a slip (the `iss` field) -- the one letting go of
  power, who can hand over less than they received, never more.
- **chain**: the ordered list of slips from the original user down to the agent making the
  call.
- **scope**: the one specific thing a slip allows (a tool name, for example) -- it can only
  get narrower at each step down the chain, never wider.
- **proof** (invocation proof): the signed request itself -- "I am using this chain to call
  this tool, with these exact arguments, right now."
- **audience**: which tool server a proof is made for -- a proof made for one server is
  refused by any other.
- **nonce**: a random, single-use number inside a proof, so the same proof cannot be
  replayed to make the same call happen twice.
- **verifier**: the code that checks a chain and a proof before letting a tool run, and
  refuses with one fixed reason if anything is wrong.
- **trust anchor**: the public key(s) a verifier is willing to accept as the root of a chain
  -- who may issue the very first slip.
- **root issuer**: the issuer of a chain's opening slip -- the server must already trust that
  name as a trust anchor before anything built on it is accepted.
- **replay**: reusing a proof that already succeeded once, to try to make the same call
  happen twice.
