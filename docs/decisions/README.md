# Decision records

Short notes on choices made for the gRPC binding (`src/agent_lineage/grpc_binding.py`)
that are not obvious from the code or from `docs/design-notes.md` alone, and that another
binding author (or our own future selves) would otherwise have to re-derive.

1. [0001: raw-bytes args digest, not RFC 8785 JCS](0001-grpc-raw-bytes-args-digest.md)
2. [0002: gRPC's default metadata-size limits conflict with our chain cap](0002-grpc-metadata-size-limits.md)
3. [0003: error-code mapping, and streaming out of scope for v0.1](0003-grpc-error-mapping-and-streaming-scope.md)
