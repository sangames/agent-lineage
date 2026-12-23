# Security policy

agent-lineage is itself a security test pack and a reference verifier: a weakness in either
one is exactly the kind of thing we want reported.

## Reporting a vulnerability

Please report privately, not in a public issue.

Please report vulnerabilities privately using the "Report a vulnerability" button on this
repository's Security tab (GitHub private vulnerability reporting). Do not open a public
issue.

Please include:
- which file or vector is affected (for example, a specific `vectors/*.json` case, or a rule
  in `src/agent_lineage/verify.py`),
- what a correct verifier should have done, and what this one actually did,
- a minimal reproduction if you have one.

## Our disclosure timeline

We follow the same timeline we use for other projects: **90 days** from the first private
report to public disclosure, or sooner if a fix ships before then. We will keep you updated
as we work on a fix, and we will credit your report (unless you ask us not to) when we
disclose.

If agent-lineage's own tests find a weakness in **another** project (an implementation we
tested against, for example), we report that privately to its maintainers first, on the same
timeline, before saying anything public about it. See "If you maintain a delegation
verifier" in [`docs/write-your-own-checker.md`](docs/write-your-own-checker.md#if-you-maintain-a-delegation-verifier).
