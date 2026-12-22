"""Trust anchors (rotation, expiry, max_scope), the identity_check hook, and the audit record."""
import json
import logging

import pytest

from agent_lineage import (AnchorConfigError, ErrorCode, VerificationError, load_trust_anchors,
                           static_allow_list, verify_invocation)
from agent_lineage.anchors import parse_anchor
from agent_lineage.keys import b64u, public_b64
from test_fuzz import (ANCHORS, ARGS, AUD, CHAIN, NOW, ORCH, PROOF, USER, WORKER, assemble, key,
                       refused_with, run)

PUB, USER_NEW = public_b64(USER), key("user-new")


def anchor(*keys, max_scope=None):
    entry = {"keys": [dict(key=public_b64(k), **({} if t is None else {"not_after": t}))
                      for k, t in keys]}
    if max_scope is not None:
        entry["max_scope"] = max_scope
    return {"user": entry}


def chain_signed_by(signer):
    """The same chain as CHAIN, with its root link signed by another key."""
    from agent_lineage import issue_delegation, issue_proof
    a = issue_delegation(signer, issuer="user", delegate="orch", delegate_key=ORCH,
                         scope=["read_issue", "post_comment"], ttl=3600, now=NOW)
    b = issue_delegation(ORCH, issuer="orch", delegate="worker", delegate_key=WORKER,
                         scope=["read_issue"], ttl=1800, prev=a, now=NOW)
    return [a, b], issue_proof(WORKER, caller="worker", audience=AUD, tool="read_issue",
                               args=ARGS, chain=[a, b], nonce="n-1", now=NOW)


# ---- the two forms, and loading ---------------------------------------------------------------

def test_the_old_string_form_still_works():
    assert run(CHAIN, PROOF, trust_anchors={"user": PUB}).caller == "worker"


def test_the_object_form_works():
    assert run(CHAIN, PROOF, trust_anchors=anchor((USER, None))).caller == "worker"


def test_already_loaded_anchors_are_accepted_by_the_verifier():
    loaded = load_trust_anchors(anchor((USER, None)))
    assert run(CHAIN, PROOF, trust_anchors=loaded).caller == "worker"


BAD_ENTRIES = [
    5, None, [], {}, {"keys": []}, {"keys": "x"}, {"keys": {}}, {"keys": [5]}, {"keys": [{}]},
    {"keys": [{"key": 5}]}, {"keys": [{"key": "not base64url!"}]}, {"keys": [{"key": b64u(b"\0" * 32)}]},
    {"keys": [{"key": PUB, "not_after": True}]}, {"keys": [{"key": PUB, "not_after": "9"}]},
    {"keys": [{"key": PUB, "not_after": 1.5}]}, {"keys": [{"key": PUB, "extra": 1}]},
    {"keys": [{"key": PUB}], "max_scope": "read_issue"}, {"keys": [{"key": PUB}], "max_scope": [1]},
    {"keys": [{"key": PUB}], "max_scopes": []}, "short", "",
]


@pytest.mark.parametrize("entry", BAD_ENTRIES, ids=lambda e: repr(e)[:40])
def test_a_bad_entry_is_refused_by_the_loader_and_is_malformed_in_the_verifier(entry):
    with pytest.raises(AnchorConfigError):
        parse_anchor(entry)
    with pytest.raises(AnchorConfigError):
        load_trust_anchors({"user": entry})
    assert refused_with(CHAIN, PROOF, trust_anchors={"user": entry}) is ErrorCode.MALFORMED


def test_the_loader_stops_at_the_first_bad_entry_and_names_it():
    with pytest.raises(AnchorConfigError) as e:
        load_trust_anchors({"good": PUB, "broken": {"keys": []}, "worse": 5})
    assert "broken" in str(e.value) and "worse" not in str(e.value)


@pytest.mark.parametrize("config", [[], "x", None, {5: PUB}])
def test_the_loader_wants_a_mapping_of_names(config):
    with pytest.raises(AnchorConfigError):
        load_trust_anchors(config)


def test_the_lazy_check_ignores_entries_the_chain_does_not_use():
    """A broken entry for ANOTHER root must not stop requests for this one."""
    assert run(CHAIN, PROOF, trust_anchors={"user": PUB, "someone-else": 5}).caller == "worker"


# ---- expiry and rotation -------------------------------------------------------------------------

@pytest.mark.parametrize("not_after,expected", [
    (None, None), (NOW + 1, None), (NOW, ErrorCode.UNKNOWN_ROOT), (NOW - 1, ErrorCode.UNKNOWN_ROOT)])
def test_a_key_is_trusted_until_not_after(not_after, expected):
    assert refused_with(CHAIN, PROOF, trust_anchors=anchor((USER, not_after))) is expected


def test_rotation_with_an_overlap():
    new_chain, new_proof = chain_signed_by(USER_NEW)
    both = anchor((USER, NOW + 1000), (USER_NEW, None))
    assert refused_with(CHAIN, PROOF, trust_anchors=both) is None             # old key, still valid
    assert refused_with(new_chain, new_proof, trust_anchors=both) is None     # new key


def test_after_the_old_key_expires_only_the_new_one_works():
    new_chain, new_proof = chain_signed_by(USER_NEW)
    rotated = anchor((USER, NOW - 1), (USER_NEW, None))
    assert refused_with(new_chain, new_proof, trust_anchors=rotated) is None
    assert refused_with(CHAIN, PROOF, trust_anchors=rotated) is ErrorCode.UNKNOWN_ROOT


def test_an_expired_key_is_never_used_to_accept():
    """If every key has expired, nobody is trusted, whoever signed the root."""
    stranger_chain, stranger_proof = chain_signed_by(key("mallory"))
    gone = anchor((USER, NOW - 1))
    assert refused_with(stranger_chain, stranger_proof, trust_anchors=gone) is ErrorCode.UNKNOWN_ROOT
    live = anchor((USER, None))
    assert refused_with(stranger_chain, stranger_proof, trust_anchors=live) is ErrorCode.BAD_SIGNATURE


# ---- max_scope --------------------------------------------------------------------------------------

@pytest.mark.parametrize("ceiling,expected", [
    (["read_issue", "post_comment"], None), (["read_issue", "post_comment", "x"], None),
    (["read_issue"], ErrorCode.SCOPE_WIDENED), ([], ErrorCode.SCOPE_WIDENED), (["*"], ErrorCode.SCOPE_WIDENED)])
def test_max_scope_caps_the_root_links_scope(ceiling, expected):
    assert refused_with(CHAIN, PROOF, trust_anchors=anchor((USER, None), max_scope=ceiling)) is expected


# ---- identity_check ------------------------------------------------------------------------------------

def test_the_hook_sees_every_link_in_order_with_its_name_and_key():
    seen = []
    run(CHAIN, PROOF, identity_check=lambda sub, cnf: seen.append((sub, cnf)) or True)
    assert seen == [("orch", public_b64(ORCH)), ("worker", public_b64(WORKER))]


@pytest.mark.parametrize("answer", [False, None, 1, "yes", [], 0])
def test_only_exactly_true_passes(answer):
    assert refused_with(CHAIN, PROOF, identity_check=lambda s, c: answer) is ErrorCode.WRONG_SIGNER


def test_a_hook_that_raises_is_a_refusal_and_is_logged(caplog):
    def boom(sub, cnf):
        raise RuntimeError("directory is down")
    with caplog.at_level(logging.ERROR, logger="agent_lineage.audit"):
        assert refused_with(CHAIN, PROOF, identity_check=boom) is ErrorCode.WRONG_SIGNER
    [record] = [r for r in caplog.records if r.name == "agent_lineage.audit"]
    assert record.levelno == logging.ERROR and record.exc_info and "directory is down" in str(record.exc_info[1])
    assert "orch" in record.getMessage()


def test_the_hook_only_sees_links_that_passed_the_other_rules():
    seen = []
    chain, proof = assemble(edit1={"scope": ["read_issue", "delete_repo"]})  # link 1 widens scope
    assert refused_with(chain, proof, identity_check=lambda s, c: seen.append(s) or True) is ErrorCode.SCOPE_WIDENED
    assert seen == ["orch"]


def test_a_fooled_delegation_to_an_unknown_agent_is_stopped_by_the_allow_list():
    from agent_lineage import issue_delegation, issue_proof
    evil = key("evil-agent")
    l1 = issue_delegation(ORCH, issuer="orch", delegate="evil-agent", delegate_key=evil,
                          scope=["read_issue"], ttl=1800, prev=CHAIN[0], now=NOW)
    chain = [CHAIN[0], l1]
    proof = issue_proof(evil, caller="evil-agent", audience=AUD, tool="read_issue", args=ARGS,
                        chain=chain, nonce="n-9", now=NOW)
    assert refused_with(chain, proof) is None                      # without the hook: a valid chain
    check = static_allow_list({"orch": public_b64(ORCH)})
    assert refused_with(chain, proof, identity_check=check) is ErrorCode.WRONG_SIGNER


def test_static_allow_list():
    check = static_allow_list({"orch": "K1"})
    assert check("orch", "K1") is True
    assert check("orch", "K2") is False and check("stranger", "K1") is False
    with pytest.raises(ValueError):
        static_allow_list({"orch": 5})


def test_the_allow_list_is_a_snapshot():
    mine = {"orch": "K1"}
    check = static_allow_list(mine)
    mine["evil"] = "K9"
    assert check("evil", "K9") is False


# ---- the audit record ---------------------------------------------------------------------------------------

def test_an_accepted_call_returns_a_full_record():
    v = run(CHAIN, PROOF)
    assert (v.root, v.chain, v.caller, v.tool) == ("user", ["user", "orch", "worker"], "worker", "read_issue")
    assert (v.audience, v.nonce, v.time) == (AUD, "n-1", NOW)
    assert v.audit_record() == {"event": "accepted", "root": "user", "chain": ["user", "orch", "worker"],
                                "caller": "worker", "tool": "read_issue", "aud": AUD, "nonce": "n-1", "time": NOW}


def test_the_record_holds_no_arguments_and_no_tokens():
    from agent_lineage import issue_proof
    args = {"secret": "hunter2"}
    proof = issue_proof(WORKER, caller="worker", audience=AUD, tool="read_issue", args=args,
                        chain=CHAIN, nonce="n-5", now=NOW)
    text = json.dumps(run(CHAIN, proof, args=args).audit_record())
    assert "n-5" in text  # the record exists and is the one for this call
    assert "hunter2" not in text and proof.split(".")[2] not in text and CHAIN[0].split(".")[2] not in text
