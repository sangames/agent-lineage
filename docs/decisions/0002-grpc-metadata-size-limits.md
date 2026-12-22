# 0002: gRPC's default metadata-size limits conflict with our chain cap

## Context

Our own rule (`docs/design-notes.md`, `verify.py`) caps a single token at 8192 characters and a whole
chain's joined token text at 65536 characters (64 KB) -- past either, we refuse as
`malformed`. A legitimate chain anywhere near that 64 KB ceiling is something our own rules
are supposed to accept.

gRPC (the C-core underneath `grpcio`, confirmed against the C++ API reference at
https://grpc.github.io/grpc/cpp/group__grpc__arg__keys.html, v1.86.0) enforces its own,
much smaller, metadata-size limits before any application code -- including our
interceptor -- ever runs:

- `grpc.max_metadata_size` (soft limit): defaults to **8 KB**, or `0.8 x absolute_max_metadata_size`
  if that one is set.
- `grpc.absolute_max_metadata_size` (hard limit): defaults to **16 KB**, or
  `1.25 x max_metadata_size` if that one is set.

Our provenance metadata entry is a JSON object (`{"chain": [...], "proof": "..."}`) carried
in a `-bin` metadata key, which gRPC base64-encodes on the wire, inflating it by roughly
4/3 on top of whatever JSON overhead our own envelope already adds over the raw token text.
A chain anywhere near our own 64 KB cap is therefore already past gRPC's *default* hard
limit by a wide margin -- and would be rejected by the transport, not by us, before our
interceptor is ever invoked.

## Decision

We do not lower our own 64 KB chain cap to fit gRPC's tiny defaults: that cap is shared
with every other binding and vector, and lowering it here would make the gRPC binding
reject chains the rest of the project calls legitimate.

Instead, `grpc_binding.py` exposes two constants a caller is expected to pass into their own
server and channel construction:

```python
RECOMMENDED_SERVER_OPTIONS = (
    ("grpc.max_metadata_size", 100 * 1024),
    ("grpc.absolute_max_metadata_size", 128 * 1024),
)
RECOMMENDED_CHANNEL_OPTIONS = RECOMMENDED_SERVER_OPTIONS
```

This is a recommendation, not a default we can silently force: gRPC gives no way for a
library (as opposed to the application wiring up `grpc.server`/`grpc.insecure_channel`) to
raise a caller's own channel options out from under them. 128 KB was picked to sit
comfortably above our 64 KB chain cap plus its base64/JSON-envelope overhead, with headroom
to spare, while staying far below gRPC's own default *message* size limits (unrelated to
metadata) so it introduces no other surprise.

## Consequences

- `tests/test_grpc_failure_modes.py::test_chain_past_grpc_default_metadata_limit_fails_closed`
  confirms the conflict is real: a multi-hop chain (5 hops, about 30 KB -- well inside our
  own 64 KB cap, but comfortably past gRPC's 16 KB hard default) is refused by gRPC's
  *default* options, cleanly (a transport-level error, never a crash or a hang).
- `tests/test_grpc_failure_modes.py::test_chain_past_grpc_default_metadata_limit_succeeds_with_recommended_options`
  confirms the same chain succeeds once `RECOMMENDED_SERVER_OPTIONS`/
  `RECOMMENDED_CHANNEL_OPTIONS` are applied on both ends.
- `tests/test_grpc_failure_modes.py::test_even_the_raised_limit_fails_closed_cleanly` confirms
  that something larger still than even the raised limit still fails closed and cleanly.
- **A transport-level rejection never reaches our code.** When gRPC's own metadata-size
  limit refuses a call, our interceptor's `intercept_service` is never invoked at all (gRPC
  rejects it at a lower layer, before dispatch). This means: no `VerificationError` is
  raised, nothing is written to the `agent_lineage.audit` logger, and the refusal the client
  sees (`RESOURCE_EXHAUSTED` or similar, confirmed empirically rather than guaranteed by any
  gRPC spec we found) comes entirely from gRPC itself, in gRPC's own words, not ours. The
  audit log's accepted/refused pair (`docs/design-notes.md`'s audit-trail guarantee) is therefore only
  ever a record of calls our own code actually evaluated; a transport-level-oversized chain
  leaves **no trace at all** in that log. Anyone relying on the audit log to see every
  attempt against a server needs a separate, transport-level metric (e.g. gRPC's own
  server-side stats) to see these.
- A caller who does not apply `RECOMMENDED_*_OPTIONS` is choosing gRPC's tiny defaults; that
  is a legitimate choice (e.g. if they know their chains are always small), not a bug in the
  binding.
