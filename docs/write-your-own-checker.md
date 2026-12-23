# Writing your own checker

This project's value is the attack cases, not a format only Python can read. If you are
writing a verifier for signed delegation chains in another language, this page is what you
need: the vector format, the command-line contract a harness expects, and how to check your
program against the public vectors.

## 1. The vector format

Each file under `vectors/*.json` is one case: a chain of delegation records, one invocation
proof, and the answer a correct verifier must give. The full field-by-field table is in
[`vectors/README.md`](../vectors/README.md#file-format); `vectors/schema.json` is the same
format as a JSON Schema (2020-12), and `tests/test_json_vectors.py` validates every vector
against it, so the schema is never out of date with the files it describes.

## 2. The command-line contract

[`tools/run_external.py`](../tools/run_external.py) runs any program, once per vector file:

- the vector's raw JSON text goes to the program's **stdin**, then stdin is closed;
- the program must print exactly **one line of stdout per call in the vector**, in order:
  `ok`, one of the 14 fixed error codes (see the table in [the error codes](errors-and-transports.md#the-14-error-codes)),
  or `refused` (for an implementation that has no error codes of its own, or cannot tell
  which rule fired);
- nothing else goes to stdout -- anything else makes that line's answer unreadable and the
  vector fails;
- the program is run fresh for each vector file, with a timeout (default 5s) and a capped
  stdout size (default 64 KiB); a crash, timeout, non-zero exit, or output over the cap
  fails every call in that vector, without stopping the rest of the run.

`--cmd` is split with `shlex` and run as an argument list, never through a shell, so neither
a vector's content nor a hostile `--cmd` can trigger shell metacharacter expansion.

## 3. Running it

```bash
python tools/run_external.py --cmd "<your program>"
```

`--expectations FILE` names a JSON file overriding the computed pass/fail for named vectors
with a human judgement call, `"differs_by_design"` or `"not_expressible"`, each with a
`"reason"` -- see [`examples/java-runner/expectations.json`](../examples/java-runner/expectations.json)
for the shape. Only `"pass"` and `"fail"` are ever computed. `--out FILE` writes the full
results as JSON. Run `python tools/run_external.py --help` for every option.

## 4. Worked examples

- **Python** ([`tools/reference_runner.py`](../tools/reference_runner.py)): the protocol
  wrapped directly around this project's own verifier. Scores 141/141 -- it should, since
  it's the reference the vectors were written against.
- **Java** ([`examples/java-runner`](../examples/java-runner)): a minimal implementation
  (JDK 17+, no frameworks) of a chunk of the rules. 109 pass, 9 of them via a generic
  `refused` rather than naming the exact code, 32 `not_expressible` with reasons recorded in
  its own `expectations.json`. See that directory's own README for what it does and does not
  implement.
- **Go and Rust**: `vectors/README.md` shows the stdin-in, one-line-per-call-out shape in
  both, as short illustrations only -- neither is run or scored by this project.

## 5. If a vector fails

Read the vector's own `description` field first -- it names the one thing that case is
trying to prove. If your program disagrees with the expected answer and you believe the
vector is wrong, open an issue; if you believe your program is wrong, the fix belongs in your
own implementation, not here (vectors, once published, never change -- see
`vectors/README.md`'s "Versioning" section).

## If you maintain a delegation verifier

If you maintain a delegation verifier, either open an issue asking for this suite to be run
against it, or run it yourself -- the vectors and the harness are both public. A run by this
project is done locally, against the implementation's own public code, and a weakness found
is reported to the maintainer privately first, before anything is said publicly.
