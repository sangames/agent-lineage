"""What a caller who uses `verify_invocation` directly (no binding in front) can rely on."""
import math
from collections import OrderedDict

import pytest

from agent_lineage import ErrorCode, VerificationError, issue_delegation, issue_proof, verify_invocation
from agent_lineage.keys import generate, public_b64
from agent_lineage.records import args_digest

USER, AGENT = generate(), generate()
ANCHORS = {"user": public_b64(USER)}
CHAIN = [issue_delegation(USER, issuer="user", delegate="agent", delegate_key=AGENT,
                          scope=["read_issue"])]
PROOF = issue_proof(AGENT, caller="agent", audience="server", tool="read_issue", args={},
                    chain=CHAIN)


def _verify(chain=CHAIN, args=None):
    return verify_invocation(chain, PROOF, tool="read_issue", args={} if args is None else args,
                             trust_anchors=ANCHORS, audience="server")


@pytest.mark.parametrize("chain", [{"a": 1}, 5, "abc", None],
                         ids=["dict", "int", "str", "none"])
def test_a_chain_that_is_not_a_list_is_malformed(chain):
    with pytest.raises(VerificationError) as err:
        _verify(chain=chain)
    assert err.value.code is ErrorCode.MALFORMED


# The `args: ...` refusal passes on the text of an exception raised while the arguments were
# digested. It may name argument KEYS (the path to the bad value). It must not repeat a VALUE.
SECRET_INT = 7_777_777_777_777_777_777
SECRET_TEXT = "SECRETVALUE"


@pytest.mark.parametrize("value", [
    SECRET_INT, float(SECRET_INT), math.nan, math.inf, SECRET_TEXT.encode(), {SECRET_TEXT},
    SECRET_TEXT + "\ud800", [1, SECRET_INT], {1: SECRET_INT},
], ids=["int", "float", "nan", "inf", "bytes", "set", "lone-surrogate", "in-list",
        "non-string-key"])
def test_the_args_refusal_text_names_keys_but_never_values(value):
    with pytest.raises(VerificationError) as err:
        _verify(args={"the_key": value})
    assert err.value.code is ErrorCode.MALFORMED
    assert err.value.detail.startswith("args: ")
    for leaked in (SECRET_TEXT, str(SECRET_INT), "7.77", "nan", "inf,"):
        assert leaked not in err.value.detail


def test_the_args_refusal_text_can_name_a_key():
    with pytest.raises(VerificationError) as err:
        _verify(args={"account_number": SECRET_INT})
    assert err.value.detail == "args: args.account_number: integer beyond 2**53 - 1"


class _Int(int):
    pass


class _Float(float):
    pass


# Types JSON never produces, but a direct caller can pass. The number check must see inside them.
@pytest.mark.parametrize("value", [
    (SECRET_INT,), (float(SECRET_INT),), _Int(SECRET_INT), _Float(SECRET_INT), [(1, SECRET_INT)],
    OrderedDict(inner=SECRET_INT), (math.nan,),
], ids=["tuple", "float-in-tuple", "int-subclass", "float-subclass", "nested-tuple",
        "dict-subclass", "nan-in-tuple"])
def test_unsafe_numbers_are_refused_inside_any_container_or_number_type(value):
    with pytest.raises(VerificationError) as err:
        _verify(args={"the_key": value})
    assert err.value.code is ErrorCode.MALFORMED
    assert err.value.detail.startswith("args: args.the_key")
    for leaked in (str(SECRET_INT), "7.77"):
        assert leaked not in err.value.detail


def test_a_tuple_of_safe_numbers_digests_like_a_list():
    assert args_digest({"a": (1, 2)}) == args_digest({"a": [1, 2]})
