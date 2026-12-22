#!/usr/bin/env python3
"""Mutation pass over the DFMEA's S>=9 rows (docs/dfmea.md): for each row, back up the file,
remove or invert the one control that row describes, run the named test(s), record whether
they failed (= the control is proven to matter, "mutation-checked: yes"), then restore the
file and verify the restore byte for byte before moving to the next row.

BYTECODE-CACHE PITFALL (read this before trusting a "SURVIVED" result): running many rapid
mutate -> test -> restore cycles on the same source files in one process can make a later
subprocess load a STALE compiled .pyc instead of the file as it is on disk right now, so a
control that really does work can be reported as "survived" by mistake. This happened once:
several rows falsely looked broken until this was root-caused by reproducing the exact
mutation sequence in isolation. Three things close it, and this script does all three:
(1) `python -B` on every subprocess (never write a .pyc), (2) `PYTHONDONTWRITEBYTECODE=1` in
that subprocess's environment, and (3) `pytest -p no:cacheprovider` (pytest's own cache can
also go stale across runs). If you ever see a "SURVIVED" you don't believe, also clear
`src/agent_lineage/__pycache__` by hand before rerunning -- these three flags stop new stale
bytecode from being written, but won't remove bytecode a run before this script existed
already left on disk.

Not wired into CI: it mutates real source files on disk (restored immediately after each
row, but a crash mid-run could leave one mutated) and takes long enough that a human should
read its output, not a pipeline. Run it manually: `python tools/mutation_pass.py` from the
repo root, with the project's venv on PATH.
"""
import os
import subprocess
from pathlib import Path

ENV = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")

ROOT = Path(__file__).resolve().parent.parent
PY = ROOT / ".venv" / "bin" / "python"

FILES = {
    "verify": ROOT / "src/agent_lineage/verify.py",
    "keys": ROOT / "src/agent_lineage/keys.py",
    "grpc": ROOT / "src/agent_lineage/grpc_binding.py",
    "anchors": ROOT / "src/agent_lineage/anchors.py",
}

MUTATIONS = [
    dict(row="V1", file="verify",
         old='    if header.get("alg") != "EdDSA" or header.get("typ") != typ:\n        raise VerificationError(ErrorCode.MALFORMED, "wrong alg or typ")',
         new='    if False and (header.get("alg") != "EdDSA" or header.get("typ") != typ):\n        raise VerificationError(ErrorCode.MALFORMED, "wrong alg or typ")',
         tests=["tests/test_jwt_attacks.py::test_hs256_signed_with_the_public_key_is_refused"]),
    dict(row="V3", file="verify",
         old='    extra = sorted(set(header) - _HEADER_FIELDS)\n    if extra:',
         new='    extra = sorted(set(header) - _HEADER_FIELDS)\n    if False and extra:',
         tests=["tests/test_json_vectors.py::test_vector[header_has_jwk_on_proof]"]),
    dict(row="V5", file="keys",
         old='    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))\n    if b64u(raw) != text:\n        raise ValueError("not canonical base64url")',
         new='    raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))\n    if False and b64u(raw) != text:\n        raise ValueError("not canonical base64url")',
         tests=["tests/test_json_vectors.py::test_vector[token_signature_alias_spelling_link]"]),
    dict(row="V6", file="keys",
         old='    if not crypto_core_ed25519_is_valid_point(raw):',
         new='    if False and not crypto_core_ed25519_is_valid_point(raw):',
         tests=["tests/test_json_vectors.py::test_vector[cnf_is_the_all_zero_key]"]),
    dict(row="V7", file="verify",
         old='            if not set(scope) <= set(parent["scope"]):\n                raise VerificationError(ErrorCode.SCOPE_WIDENED, f"link {i}")',
         new='            if False and not set(scope) <= set(parent["scope"]):\n                raise VerificationError(ErrorCode.SCOPE_WIDENED, f"link {i}")',
         tests=["tests/test_json_vectors.py::test_vector[scope_widened]"]),
    dict(row="V8", file="verify",
         old='            if claims["exp"] > parent["exp"]:\n                raise VerificationError(ErrorCode.EXPIRY_WIDENED, f"link {i}")',
         new='            if False and claims["exp"] > parent["exp"]:\n                raise VerificationError(ErrorCode.EXPIRY_WIDENED, f"link {i}")',
         tests=["tests/test_json_vectors.py::test_vector[expiry_widened]"]),
    dict(row="V9", file="verify",
         old='            if "max_depth" in parent and (limit is None or limit > parent["max_depth"]):\n                raise VerificationError(ErrorCode.SCOPE_WIDENED, f"link {i} max_depth")',
         new='            if False and "max_depth" in parent and (limit is None or limit > parent["max_depth"]):\n                raise VerificationError(ErrorCode.SCOPE_WIDENED, f"link {i} max_depth")',
         tests=["tests/test_json_vectors.py::test_vector[max_depth_claim_raised]"]),
    dict(row="V10", file="verify",
         old='        if claims["sub"] in subjects:\n            raise VerificationError(ErrorCode.BROKEN_LINK, f"link {i} agent appears twice")',
         new='        if False and claims["sub"] in subjects:\n            raise VerificationError(ErrorCode.BROKEN_LINK, f"link {i} agent appears twice")',
         tests=["tests/test_json_vectors.py::test_vector[same_agent_twice]"]),
    dict(row="V11+V12", file="verify",
         old='_TOOL_ID_RE = re.compile(r"^[A-Za-z0-9._:/-]{1,128}$")',
         new='_TOOL_ID_RE = re.compile(r".*")',
         tests=["tests/test_json_vectors.py::test_vector[homoglyph_tool_name_refused]",
                "tests/test_json_vectors.py::test_vector[star_scope_is_not_a_wildcard]"]),
    dict(row="V13", file="verify",
         old='    if p["chain"] != digest(chain[-1]):\n        raise VerificationError(ErrorCode.PROOF_NOT_BOUND, "chain digest")',
         new='    if False and p["chain"] != digest(chain[-1]):\n        raise VerificationError(ErrorCode.PROOF_NOT_BOUND, "chain digest")',
         tests=["tests/test_json_vectors.py::test_vector[proof_not_bound_to_chain]"]),
    dict(row="V14", file="verify",
         old='    except Exception:\n        AUDIT.exception("identity_check raised for %r (%s); refusing", sub, where)\n        raise VerificationError(ErrorCode.WRONG_SIGNER, f"{where}: identity_check raised")',
         new='    except Exception:\n        AUDIT.exception("identity_check raised for %r (%s); refusing", sub, where)\n        allowed = True  # MUTATED',
         tests=["tests/test_anchors_identity.py::test_a_hook_that_raises_is_a_refusal_and_is_logged"]),
    dict(row="V17", file="verify",
         old='    if claims["exp"] <= now:\n        raise VerificationError(ErrorCode.EXPIRED)',
         new='    if False and claims["exp"] <= now:\n        raise VerificationError(ErrorCode.EXPIRED)',
         tests=["tests/test_json_vectors.py::test_vector[expired_link]"]),
    dict(row="R2", file="verify",
         old='            expired = [k for k, deadline in self._deadlines.items() if elapsed_clock >= deadline]',
         new='            expired = []  # MUTATED: never evict',
         tests=["tests/test_clock_jump.py::test_forward_jump_alone_with_real_time_elapsed_still_evicts_correctly"]),
    dict(row="CLK2", file="verify",
         old=(
             '    def check_and_add(self, key: Tuple[str, str], forget_after: int, now: int) -> bool:\n'
             '        with self._lock:\n'
             '            elapsed_clock = self.monotonic_clock()\n'
             '            expired = [k for k, deadline in self._deadlines.items() if elapsed_clock >= deadline]\n'
             '            for k in expired:\n'
             '                del self._deadlines[k]\n'
             '                del self.seen[k]\n'
             '            seen = key in self.seen\n'
             '            self._between_check_and_add()  # no-op; a test may patch this in to force a race\n'
             '            if seen:\n'
             '                return False\n'
             '            self.seen[key] = forget_after\n'
             '            self._deadlines[key] = elapsed_clock + (forget_after - now)\n'
             '            return True'
         ),
         new=(
             '    def check_and_add(self, key: Tuple[str, str], forget_after: int, now: int) -> bool:\n'
             '        with self._lock:\n'
             '            # MUTATED (CLK2): back to wall-clock-only eviction, the bug this fix closed.\n'
             '            expired = [k for k, when in self.seen.items() if when <= now]\n'
             '            for k in expired:\n'
             '                del self.seen[k]\n'
             '            seen = key in self.seen\n'
             '            self._between_check_and_add()  # no-op; a test may patch this in to force a race\n'
             '            if seen:\n'
             '                return False\n'
             '            self.seen[key] = forget_after\n'
             '            return True'
         ),
         tests=["tests/test_clock_jump.py::test_backward_jump_alone_never_evicts_an_entry_that_still_has_time_left",
                "tests/test_clock_jump.py::test_forward_then_backward_jump_no_longer_lets_a_replay_through"]),
    dict(row="A1+A2", file="anchors",
         old='    def live(self, now: int) -> bool:\n        return self.not_after is None or self.not_after > now',
         new='    def live(self, now: int) -> bool:\n        return True  # MUTATED',
         tests=["tests/test_anchors_identity.py::test_a_key_is_trusted_until_not_after",
                "tests/test_anchors_identity.py::test_rotation_with_an_overlap",
                "tests/test_anchors_identity.py::test_after_the_old_key_expires_only_the_new_one_works",
                "tests/test_anchors_identity.py::test_an_expired_key_is_never_used_to_accept"]),
    dict(row="A3", file="verify",
         old='            if anchor.max_scope is not None and not set(scope) <= anchor.max_scope:\n                raise VerificationError(ErrorCode.SCOPE_WIDENED, "root scope is beyond the anchor\'s max_scope")',
         new='            if False and anchor.max_scope is not None and not set(scope) <= anchor.max_scope:\n                raise VerificationError(ErrorCode.SCOPE_WIDENED, "root scope is beyond the anchor\'s max_scope")',
         tests=["tests/test_json_vectors.py::test_vector[anchor_max_scope_exceeded]"]),
    dict(row="G1", file="grpc",
         old='    if len(bin_matches) + len(text_matches) > 1:\n        raise VerificationError(ErrorCode.MALFORMED, "duplicate provenance metadata")',
         new='    if False and len(bin_matches) + len(text_matches) > 1:\n        raise VerificationError(ErrorCode.MALFORMED, "duplicate provenance metadata")',
         tests=["tests/test_grpc_failure_modes.py::test_duplicate_provenance_metadata_same_key_is_refused",
                "tests/test_grpc_failure_modes.py::test_both_text_and_bin_versions_of_the_key_is_refused"]),
    dict(row="G2", file="grpc",
         old='    if len(bin_matches) != 1:\n        raise VerificationError(ErrorCode.MALFORMED, "missing provenance metadata")',
         new='    if False and len(bin_matches) != 1:\n        raise VerificationError(ErrorCode.MALFORMED, "missing provenance metadata")\n    if not bin_matches:\n        bin_matches = [b""]',
         tests=["tests/test_grpc_failure_modes.py::test_no_provenance_metadata_at_all_is_unauthenticated"]),
    dict(row="G3", file="grpc",
         old='        if handler.request_streaming or handler.response_streaming:',
         new='        if False and (handler.request_streaming or handler.response_streaming):',
         tests=["tests/test_grpc_failure_modes.py::test_client_streaming_call_is_refused_as_unimplemented",
                "tests/test_grpc_failure_modes.py::test_server_streaming_call_is_refused_as_unimplemented"]),
]

for m in MUTATIONS:
    assert m["old"], m["row"]

results = []
for m in MUTATIONS:
    path = FILES[m["file"]]
    original = path.read_text()
    assert m["old"] in original, f"{m['row']}: old_text not found in {m['file']}"
    path.write_text(original.replace(m["old"], m["new"], 1))
    try:
        per_test = []
        for t in m["tests"]:
            proc = subprocess.run([str(PY), "-B", "-m", "pytest", "-q", "-p", "no:cacheprovider", t],
                                  cwd=ROOT, capture_output=True, text=True, timeout=60, env=ENV)
            tail = proc.stdout.strip().splitlines()[-1] if proc.stdout.strip() else proc.stderr.strip()[-200:]
            per_test.append((t.split("::")[-1], proc.returncode != 0, tail))
        all_caught = all(caught for _, caught, _ in per_test)
        any_caught = any(caught for _, caught, _ in per_test)
        if all_caught:
            summary = "MUTATION CAUGHT (every named test failed, good)"
        elif any_caught:
            summary = "MUTATION PARTIALLY CAUGHT (only some tests failed)"
        else:
            summary = "MUTATION SURVIVED (all named tests still passed)"
        results.append((m["row"], summary, per_test))
    finally:
        path.write_text(original)
        assert path.read_text() == original, f"{m['row']}: restore failed!"

print()
for row, summary, per_test in results:
    print(f"{row:<10} {summary}")
    for name, caught, tail in per_test:
        print(f"    {name:<60} {'FAILED (caught)' if caught else 'passed (SURVIVED)':<22} {tail}")
print()
print("Rows where mutation did NOT cause every named test to fail:",
      [row for row, summary, _ in results if "SURVIVED" in summary or "PARTIALLY" in summary])
