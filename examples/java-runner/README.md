# A minimal Java runner

A worked example of `tools/run_external.py`'s protocol: JDK 17+, no build tool, no frameworks,
no external libraries. `Runner.java` has a full account, in its header comment, of what it
checks and what it deliberately does not (and why).

## Run it

    javac Runner.java
    python3 ../../tools/run_external.py --cmd "java -cp . Runner" \
        --vectors ../../vectors --expectations expectations.json

As of this writing: **105 pass** (9 of them via a generic `refused` answer rather than an exact
code -- see `vectors/README.md`, "Which vectors need an exact code"), **0 fail**, **32 not
expressible** (recorded in `expectations.json`, each with its own reason: no RFC 8785 JCS, no
`identity_check`, no token binding, a lenient JSON parser and a lenient base64url decoder, and a
simpler trust-anchor shape check than agent-lineage's own).

This runner does not need to pass every vector. It exists to prove the protocol works end to end
in a language other than Python, using only what the JDK ships.
