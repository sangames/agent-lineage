"""Transport-specific failure modes of the gRPC binding -- no new verification rule, no new
vector: every case here is about what the binding does with metadata, request bytes, call
shapes, and gRPC's own limits, not about verify_invocation's logic (already tested directly
and via tests/test_grpc_binding.py). Every case must fail closed with a clean gRPC error:
never a crash, a hang, a half-verified call, or a token/arg leaked into an error message or
the audit log.
"""
import json
import logging
import threading

import grpc
import pytest

from agent_lineage.grpc_binding import (METADATA_KEY, RECOMMENDED_CHANNEL_OPTIONS,
                                        issue_grpc_proof, provenance_metadata)
from agent_lineage.keys import generate

from _grpc_proto import echo_pb2
from _grpc_world import AUD, METHOD, STREAM_METHOD, SERVER_STREAM_METHOD, build_world, say, serving


# ---- 1. corrupted metadata ------------------------------------------------------------

def test_empty_metadata_value_is_refused(caplog):
    w = build_world()
    with caplog.at_level(logging.WARNING, logger="agent_lineage.audit"):
        with serving(w) as (stub, _):
            with pytest.raises(grpc.RpcError) as exc:
                stub.Say(echo_pb2().SayRequest(text="hi"), metadata=[(METADATA_KEY, b"")])
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "malformed" in exc.value.details()
    assert w["ran"] == []


def test_truncated_metadata_value_is_refused():
    w = build_world()
    raw = echo_pb2().SayRequest(text="hi").SerializeToString()
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=raw, chain=w["chain"])
    good = provenance_metadata(w["chain"], proof)[0][1]
    truncated = good[: len(good) // 2]
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            stub.Say(echo_pb2().SayRequest(text="hi"), metadata=[(METADATA_KEY, truncated)])
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "malformed" in exc.value.details()
    assert w["ran"] == []


def test_flipped_bytes_in_metadata_is_refused():
    w = build_world()
    raw = echo_pb2().SayRequest(text="hi").SerializeToString()
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=raw, chain=w["chain"])
    good = bytearray(provenance_metadata(w["chain"], proof)[0][1])
    good[len(good) // 2] ^= 0xFF  # flip one byte in the middle of the JSON envelope
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            stub.Say(echo_pb2().SayRequest(text="hi"), metadata=[(METADATA_KEY, bytes(good))])
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert w["ran"] == []


def test_metadata_that_is_not_json_is_refused():
    w = build_world()
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            stub.Say(echo_pb2().SayRequest(text="hi"),
                     metadata=[(METADATA_KEY, b"not json and not a jws either")])
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "malformed" in exc.value.details()
    assert w["ran"] == []


def test_metadata_with_a_malformed_jws_inside_is_refused():
    """Valid JSON envelope, but the chain/proof strings inside are not valid JWS."""
    w = build_world()
    import json

    bad = json.dumps({"chain": ["not.a.jws"], "proof": "also not a jws"}).encode()
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            stub.Say(echo_pb2().SayRequest(text="hi"), metadata=[(METADATA_KEY, bad)])
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert w["ran"] == []


# ---- 2. undecodable request body -------------------------------------------------------

def test_undecodable_body_with_otherwise_valid_metadata_is_refused_cleanly():
    """Verification must run against the raw bytes regardless of whether they parse as
    protobuf -- so this must be OUR clean error, not skip verification, and not a crash."""
    w = build_world()
    garbage = b"\xff\xfe not a protobuf message at all, but verification still ran on it"
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=garbage, chain=w["chain"])
    metadata = provenance_metadata(w["chain"], proof)
    with serving(w) as (stub, address):
        channel = grpc.insecure_channel(address, options=list(RECOMMENDED_CHANNEL_OPTIONS))
        raw_call = channel.unary_unary(METHOD, request_serializer=lambda x: x,
                                       response_deserializer=lambda x: x)
        with pytest.raises(grpc.RpcError) as exc:
            raw_call(garbage, metadata=metadata)
    assert exc.value.code() == grpc.StatusCode.INVALID_ARGUMENT
    assert "agent-lineage" in exc.value.details()
    assert w["ran"] == []


def test_undecodable_body_with_bad_metadata_reports_the_metadata_problem_first():
    """If BOTH the metadata and the body are bad, the verification error wins -- the body
    is never even looked at."""
    w = build_world()
    garbage = b"\xff\xfe not a protobuf message"
    with serving(w) as (stub, address):
        channel = grpc.insecure_channel(address, options=list(RECOMMENDED_CHANNEL_OPTIONS))
        raw_call = channel.unary_unary(METHOD, request_serializer=lambda x: x,
                                       response_deserializer=lambda x: x)
        with pytest.raises(grpc.RpcError) as exc:
            raw_call(garbage, metadata=[(METADATA_KEY, b"not json")])
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "malformed" in exc.value.details()
    assert w["ran"] == []


# ---- 3. oversized message --------------------------------------------------------------

def test_oversized_message_is_resource_exhausted_and_never_reaches_the_handler(caplog):
    w = build_world()
    big_text = "x" * (10 * 1024 * 1024)  # 10 MiB, over the 4 MiB default max receive size
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        with serving(w) as (stub, _):
            with pytest.raises(grpc.RpcError) as exc:
                say(stub, w, args_text=big_text)
    assert exc.value.code() in (grpc.StatusCode.RESOURCE_EXHAUSTED, grpc.StatusCode.UNAVAILABLE)
    assert w["ran"] == []
    # The transport rejected this before our interceptor ran: nothing in the audit log.
    assert not any("event" in r.message for r in caplog.records)


# ---- 4. unknown protobuf fields ----------------------------------------------------------

def test_unknown_field_added_after_signing_breaks_proof_not_bound():
    """SayRequestWithExtra is wire-compatible with SayRequest plus one more field. Signing
    against the SayRequest bytes, then sending the SayRequestWithExtra bytes (which still
    parses fine as a SayRequest -- protobuf ignores fields it doesn't know), must still be
    refused: the args digest is bound to the EXACT bytes, unknown fields included."""
    w = build_world()
    plain = echo_pb2().SayRequest(text="hi").SerializeToString()
    with_extra = echo_pb2().SayRequestWithExtra(text="hi", extra="not signed for").SerializeToString()
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=plain, chain=w["chain"])
    metadata = provenance_metadata(w["chain"], proof)
    with serving(w) as (stub, address):
        channel = grpc.insecure_channel(address, options=list(RECOMMENDED_CHANNEL_OPTIONS))
        raw_call = channel.unary_unary(METHOD, request_serializer=lambda x: x,
                                       response_deserializer=lambda x: x)
        with pytest.raises(grpc.RpcError) as exc:
            raw_call(with_extra, metadata=metadata)
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "proof_not_bound" in exc.value.details()
    assert w["ran"] == []


# ---- 5. duplicate metadata ------------------------------------------------------------

def test_duplicate_provenance_metadata_same_key_is_refused():
    w = build_world()
    raw = echo_pb2().SayRequest(text="hi").SerializeToString()
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=raw, chain=w["chain"])
    value = provenance_metadata(w["chain"], proof)[0][1]
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            stub.Say(echo_pb2().SayRequest(text="hi"),
                     metadata=[(METADATA_KEY, value), (METADATA_KEY, value)])
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "duplicate" in exc.value.details()
    assert w["ran"] == []


def test_different_casing_of_the_key_is_rejected_by_grpc_itself_before_it_ever_sends():
    """gRPC itself requires metadata keys to be lowercase ASCII and refuses to send a
    case-variant key at all -- so this case never reaches our own duplicate check; gRPC's
    own validation already fails it closed, just as cleanly. (Our _extract_metadata still
    folds case defensively, in case some other client library is less strict.)"""
    w = build_world()
    raw = echo_pb2().SayRequest(text="hi").SerializeToString()
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=raw, chain=w["chain"])
    value = provenance_metadata(w["chain"], proof)[0][1]
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            stub.Say(echo_pb2().SayRequest(text="hi"),
                     metadata=[(METADATA_KEY, value), (METADATA_KEY.upper(), value)])
    assert exc.value.code() == grpc.StatusCode.INTERNAL
    assert w["ran"] == []


def test_both_text_and_bin_versions_of_the_key_is_refused():
    w = build_world()
    raw = echo_pb2().SayRequest(text="hi").SerializeToString()
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=raw, chain=w["chain"])
    value = provenance_metadata(w["chain"], proof)[0][1]
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            stub.Say(echo_pb2().SayRequest(text="hi"),
                     metadata=[(METADATA_KEY, value),
                               ("agent-lineage-provenance", value.decode("latin-1"))])
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "duplicate" in exc.value.details()
    assert w["ran"] == []


# ---- 6. missing metadata ----------------------------------------------------------------

def test_no_provenance_metadata_at_all_is_unauthenticated():
    w = build_world()
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            stub.Say(echo_pb2().SayRequest(text="hi"))
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "missing" in exc.value.details()
    assert w["ran"] == []


# ---- 7. streaming calls -----------------------------------------------------------------

def test_client_streaming_call_is_refused_as_unimplemented():
    w = build_world()
    raw = echo_pb2().SayRequest(text="hi").SerializeToString()
    proof = issue_grpc_proof(w["orch"], caller="orch", audience=AUD, method=STREAM_METHOD,
                             raw_request=raw, chain=[w["chain"][0]])
    metadata = provenance_metadata([w["chain"][0]], proof)
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            stub.SayClientStream(iter([echo_pb2().SayRequest(text="hi")]), metadata=metadata)
    assert exc.value.code() == grpc.StatusCode.UNIMPLEMENTED
    assert w["ran"] == []


def test_server_streaming_call_is_refused_as_unimplemented():
    w = build_world()
    raw = echo_pb2().SayRequest(text="hi").SerializeToString()
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD,
                             method=SERVER_STREAM_METHOD, raw_request=raw, chain=w["chain"])
    metadata = provenance_metadata(w["chain"], proof)
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            list(stub.SayServerStream(echo_pb2().SayRequest(text="hi"), metadata=metadata))
    assert exc.value.code() == grpc.StatusCode.UNIMPLEMENTED
    assert w["ran"] == []


def test_streaming_refusal_writes_no_audit_record(caplog):
    w = build_world()
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        with serving(w) as (stub, _):
            with pytest.raises(grpc.RpcError):
                stub.SayClientStream(iter([echo_pb2().SayRequest(text="hi")]))
    # No verification was attempted at all, so there is no audit record of any kind.
    assert not any('"event"' in r.message for r in caplog.records)


# ---- 8. compression and deadlines --------------------------------------------------------

def test_compressed_call_verifies_the_same_as_uncompressed():
    w = build_world()
    with serving(w) as (stub, _):
        reply = say(stub, w, compression=grpc.Compression.Gzip)
    assert reply.text == "echo:hi"
    assert w["ran"] == [("Say", "hi")]


def test_deadline_exceeded_fails_cleanly_and_does_not_corrupt_the_replay_cache():
    w = build_world()

    from _grpc_world import EchoServicer

    started = threading.Event()
    release = threading.Event()

    class SlowServicer(EchoServicer):
        def Say(self, request, context):
            started.set()  # signals the handler actually began, before any sleep/timing
            release.wait(timeout=5)  # released explicitly at the end of the test, never by a guess
            return super().Say(request, context)

    w["servicer"] = SlowServicer(w["ran"])
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            say(stub, w, nonce="deadline-nonce", timeout=0.05)
        assert exc.value.code() == grpc.StatusCode.DEADLINE_EXCEEDED
        assert started.wait(timeout=5), "the handler never started at all"
        # A fresh call with the SAME nonce must still be treated as a genuine first use:
        # our own verification (and the replay-cache add) happened before the slow handler
        # even started, so re-using that nonce is correctly refused as a replay, not
        # silently allowed just because the first attempt timed out.
        with pytest.raises(grpc.RpcError) as exc2:
            say(stub, w, nonce="deadline-nonce")
    release.set()  # let the stalled handler thread finish instead of leaking it
    assert exc2.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "replayed" in exc2.value.details()


def test_client_cancellation_mid_call_does_not_corrupt_the_audit_log(caplog):
    w = build_world()

    from _grpc_world import EchoServicer

    started = threading.Event()
    release = threading.Event()

    class SlowServicer(EchoServicer):
        def Say(self, request, context):
            started.set()  # the test cancels only once it KNOWS the handler has begun
            release.wait(timeout=5)
            return super().Say(request, context)

    w["servicer"] = SlowServicer(w["ran"])
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        with serving(w) as (stub, _):
            raw = echo_pb2().SayRequest(text="hi").SerializeToString()
            proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                                     raw_request=raw, chain=w["chain"], nonce="cancel-nonce")
            metadata = provenance_metadata(w["chain"], proof)
            future = stub.Say.future(echo_pb2().SayRequest(text="hi"), metadata=metadata)
            assert started.wait(timeout=5), "the handler never started at all"
            future.cancel()
            with pytest.raises(grpc.FutureCancelledError):
                future.result()
    release.set()  # let the stalled handler thread finish instead of leaking it
    accepted = [r for r in caplog.records if '"event": "accepted"' in r.message]
    assert len(accepted) == 1  # our verification completed and logged before cancellation
    for record in caplog.records:
        assert "\n" not in record.message and "\r" not in record.message


# ---- 9. unknown method / wrong service name -----------------------------------------------

def test_unknown_method_is_refused_before_any_verification_detail(caplog):
    w = build_world()
    with caplog.at_level(logging.WARNING, logger="agent_lineage.audit"):
        with serving(w) as (stub, address):
            channel = grpc.insecure_channel(address)
            raw_call = channel.unary_unary("/agent_lineage_test.Echo/DoesNotExist",
                                           request_serializer=lambda x: x,
                                           response_deserializer=lambda x: x)
            with pytest.raises(grpc.RpcError) as exc:
                raw_call(b"", metadata=[(METADATA_KEY, b"irrelevant")])
    assert exc.value.code() == grpc.StatusCode.UNIMPLEMENTED
    assert not any("event" in r.message for r in caplog.records)


def test_wrong_service_name_is_refused_before_any_verification_detail():
    w = build_world()
    with serving(w) as (stub, address):
        channel = grpc.insecure_channel(address)
        raw_call = channel.unary_unary("/not.a.real.Service/Say",
                                       request_serializer=lambda x: x,
                                       response_deserializer=lambda x: x)
        with pytest.raises(grpc.RpcError) as exc:
            raw_call(b"")
    assert exc.value.code() == grpc.StatusCode.UNIMPLEMENTED


# ---- metadata size -------------------------------------------------------------------------

def _multi_hop_chain_over_grpc_default_limit(_unused, size_hint=20 * 1024):
    """A chain padded with extra links so its TOTAL size clears gRPC's own 8 KB/16 KB
    metadata defaults by a wide margin, while every individual token still stays
    comfortably under our own 8192-char per-token cap, and the chain itself stays at or
    under the verifier's default max_depth (5) -- still a perfectly legitimate chain by our
    own rules, not an attack vector. At the default `size_hint`, this is 5 hops and about
    30 KB of chain JSON (about 40 KB once base64-encoded on the wire) -- comfortably past
    gRPC's 16 KB hard default, not merely "near" it.

    This used to pile all the padding into two heavily-loaded hops, landing the chain's
    real total size only a few hundred bytes below gRPC's actual 16 KB hard default
    (`grpc.absolute_max_metadata_size`, see `grpc_binding.py`) -- close enough that small,
    legitimate per-run variation in the surrounding HTTP/2 frame (unrelated to this
    padding's own content, which is fixed-length) could tip the transport's enforcement
    either way, making the "fails closed under gRPC's default metadata limits" test below
    flaky under full-suite runs (confirmed non-deterministic even outside pytest, across
    hundreds of standalone repro runs -- a genuine boundary race, not test-order pollution).
    The fix is a wide margin, not a retry: spread the same total padding across several
    modestly-sized hops instead of two large ones, so growing the total size (safely past
    the 16 KB boundary) never has to trade off against the per-token or per-chain caps."""
    from agent_lineage import issue_delegation
    from agent_lineage.keys import generate

    # Each padding entry must itself stay inside the tool-id grammar's own 128-char cap.
    per_hop_raw = 4096  # expands to ~5.9 KB per token once JSON/base64 encoded -- well
                        # under the 8192-char cap, even summed with the rest of the claims
    entry_len = 100
    padding = [f"padding.entry.{i}." + "a" * (entry_len - len(f"padding.entry.{i}."))
              for i in range(per_hop_raw // entry_len)]
    num_hops = max(2, -(-size_hint // per_hop_raw))  # ceil division

    keys = [generate() for _ in range(num_hops + 1)]
    names = ["user"] + [f"hop{i}" for i in range(num_hops - 1)] + ["worker"]
    chain = []
    prev = None
    for i in range(num_hops):
        link = issue_delegation(keys[i], issuer=names[i], delegate=names[i + 1],
                                delegate_key=keys[i + 1], scope=[METHOD] + padding,
                                ttl=1800, prev=prev)
        chain.append(link)
        prev = link
    return keys[0], keys[-1], chain


def test_chain_past_grpc_default_metadata_limit_fails_closed(caplog):
    """Without RECOMMENDED_*_OPTIONS, gRPC's own 8 KB/16 KB metadata defaults reject a chain
    well within OUR 64 KB cap (about 30 KB here, over 5 hops -- see
    `_multi_hop_chain_over_grpc_default_limit`) -- before our interceptor ever runs. Must
    fail closed cleanly, never half-verified, and leave no audit trail (our code never
    executed).

    Regression test for the flake this chain's construction used to cause (see
    `_multi_hop_chain_over_grpc_default_limit`'s docstring): confirmed deterministic over
    200 standalone repro runs at the current size, where the old construction failed
    intermittently (about 1 in 25 runs) even run alone, never mind inside the full suite."""
    user, worker, chain = _multi_hop_chain_over_grpc_default_limit(None)
    from agent_lineage.grpc_binding import ProvenanceInterceptor
    from agent_lineage.keys import public_b64

    w = build_world()
    w["interceptor"] = ProvenanceInterceptor(trust_anchors={"user": public_b64(user)}, audience=AUD)
    w["chain"] = chain
    w["worker"] = worker
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        with serving(w, options=()) as (stub, _):  # the gRPC library's own tiny defaults
            with pytest.raises(grpc.RpcError) as exc:
                say(stub, w)
    assert exc.value.code() in (grpc.StatusCode.RESOURCE_EXHAUSTED, grpc.StatusCode.UNAVAILABLE,
                                grpc.StatusCode.INTERNAL)
    assert w["ran"] == []
    assert not any("event" in r.message for r in caplog.records)


def test_chain_past_grpc_default_metadata_limit_succeeds_with_recommended_options():
    user, worker, chain = _multi_hop_chain_over_grpc_default_limit(None)
    from agent_lineage.grpc_binding import ProvenanceInterceptor
    from agent_lineage.keys import public_b64

    w = build_world()
    w["interceptor"] = ProvenanceInterceptor(trust_anchors={"user": public_b64(user)}, audience=AUD)
    w["chain"] = chain
    w["worker"] = worker
    with serving(w) as (stub, _):  # RECOMMENDED_SERVER_OPTIONS by default
        reply = say(stub, w)
    assert reply.text == "echo:hi"


def test_even_the_raised_limit_fails_closed_cleanly(caplog):
    """Something that exceeds even RECOMMENDED_*_OPTIONS' raised hard limit must still fail
    closed, cleanly, with no audit trail -- the transport rejects it before our code runs."""
    user, worker, chain = _multi_hop_chain_over_grpc_default_limit(None, size_hint=400 * 1024)
    from agent_lineage.grpc_binding import ProvenanceInterceptor
    from agent_lineage.keys import public_b64

    w = build_world()
    w["interceptor"] = ProvenanceInterceptor(trust_anchors={"user": public_b64(user)}, audience=AUD)
    w["chain"] = chain
    w["worker"] = worker
    with caplog.at_level(logging.INFO, logger="agent_lineage.audit"):
        with serving(w) as (stub, _):
            with pytest.raises(grpc.RpcError) as exc:
                say(stub, w)
    assert exc.value.code() in (grpc.StatusCode.RESOURCE_EXHAUSTED, grpc.StatusCode.UNAVAILABLE,
                                grpc.StatusCode.INTERNAL)
    assert w["ran"] == []
    assert not any("event" in r.message for r in caplog.records)


# ---- tool-name length (identifier grammar, exercised via the full gRPC method name) --------

def test_tool_name_of_exactly_128_characters_is_ok():
    method = "/" + "a" * 127  # 1 (slash) + 127 = 128 total
    assert len(method) == 128
    user, orch, worker = generate(), generate(), generate()
    from agent_lineage import issue_delegation
    from agent_lineage.keys import public_b64

    l0 = issue_delegation(user, issuer="user", delegate="worker", delegate_key=worker,
                          scope=[method])
    chain = [l0]
    raw = b"irrelevant"
    proof = issue_grpc_proof(worker, caller="worker", audience=AUD, method=method,
                             raw_request=raw, chain=chain)
    from agent_lineage.verify import verify_invocation
    from agent_lineage.records import digest

    verified = verify_invocation(chain, proof, tool=method,
                                 trust_anchors={"user": public_b64(user)}, audience=AUD,
                                 precomputed_args_digest=digest(raw))
    assert verified.tool == method


def test_tool_name_of_129_characters_is_malformed():
    method = "/" + "a" * 128  # 1 (slash) + 128 = 129 total
    assert len(method) == 129
    user, orch, worker = generate(), generate(), generate()
    from agent_lineage import issue_delegation
    from agent_lineage.keys import public_b64
    from agent_lineage.errors import VerificationError

    l0 = issue_delegation(user, issuer="user", delegate="worker", delegate_key=worker,
                          scope=[method])
    chain = [l0]
    raw = b"irrelevant"
    proof = issue_grpc_proof(worker, caller="worker", audience=AUD, method=method,
                             raw_request=raw, chain=chain)
    from agent_lineage.verify import verify_invocation
    from agent_lineage.records import digest

    with pytest.raises(VerificationError) as exc:
        verify_invocation(chain, proof, tool=method,
                          trust_anchors={"user": public_b64(user)}, audience=AUD,
                          precomputed_args_digest=digest(raw))
    assert exc.value.code.value == "malformed"


@pytest.mark.parametrize("key", ["chain", "proof", "extra"])
def test_an_envelope_that_repeats_a_key_is_malformed(key):
    w = build_world()
    raw = echo_pb2().SayRequest(text="hi").SerializeToString()
    proof = issue_grpc_proof(w["worker"], caller="worker", audience=AUD, method=METHOD,
                             raw_request=raw, chain=w["chain"])
    chain_json, proof_json = json.dumps(w["chain"]), json.dumps(proof)
    again = {"chain": chain_json, "proof": proof_json, "extra": "1"}[key]
    envelope = (f'{{"chain":{chain_json},"proof":{proof_json},"extra":1,'
                f'"{key}":{again}}}').encode()
    with serving(w) as (stub, _):
        with pytest.raises(grpc.RpcError) as exc:
            stub.Say(echo_pb2().SayRequest(text="hi"), metadata=[(METADATA_KEY, envelope)])
    assert exc.value.code() == grpc.StatusCode.UNAUTHENTICATED
    assert "repeats a key" in exc.value.details()
    assert w["ran"] == []
