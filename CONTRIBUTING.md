# Contributing

Thanks for considering a contribution. A few things to know before opening a PR.

## AI assistance

If AI helped write your contribution, say so, in one line, in the PR description (for
example: "AI-assisted with Claude, reviewed by me"). This project's own code was written this
way; we ask the same of contributions. This is a disclosure, not a condition for acceptance —
we still review the content on its merits either way.

## Proposing a new attack vector

The whole point of `vectors/` is that it is adversarial and precise: every vector names the
one rule it tests and the exact answer a correct verifier must give. A new vector needs:

1. **A threat description**: what an attacker is trying to get away with, in one or two
   sentences (see any existing file's `description` field for the style).
2. **An expected result**: `"ok"`, one of the 14 error codes in `src/agent_lineage/errors.py`,
   or `"refused"` if the case only proves "this must be refused, for any reason" (rare — see
   `vectors/README.md`, "Which vectors need an exact code").
3. **A source**, if there is one: a spec, an RFC, a published test set (like
   ed25519-speccheck), a real incident, or another project's issue tracker. Say so in the
   vector's `references` field. If it is your own design, `references: []` is fine — most of
   this project's vectors are.

Open an issue with these three things first (there's an issue template for it), rather than a
PR with the finished JSON: the exact file, its `id`, and its place in `vectors/README.md`'s
tables are easiest to agree on before it is generated.

**Existing vector files never change.** Once a vector is published under a `vectors/VERSION`,
its content is frozen (see `CHANGELOG.md`). A new rule, or a fix to how an existing rule is
tested, is a **new** vector with a new `id`, generated through `tools/gen_vectors.py` and
added to `NEW_IN_<version>` there, not an edit to an old file. If you believe an existing
vector is simply wrong, open an issue explaining why rather than editing the file directly.

## Reporting a bug

Use the "bug" issue template. If the bug is a security weakness (a verifier or vector that
would let an invalid delegation chain through), see `SECURITY.md` instead — report it
privately, not as a public issue.

## Running the tests

```
pip install -e '.[dev]'
python -m pytest -q
```

A PR that changes `vectors/` must also run `python tools/gen_vectors.py` and commit the
regenerated files (including `vectors/MANIFEST.sha256`), or `tests/test_json_vectors.py`'s
`test_files_match_generator` and `test_manifest_matches_the_vector_files` will fail.
