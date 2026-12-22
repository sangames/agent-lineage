"""Fixed error codes. Every failure case in the test vectors maps to exactly one."""
from enum import Enum


class ErrorCode(str, Enum):
    BAD_SIGNATURE = "bad_signature"            # signature does not verify
    WRONG_SIGNER = "wrong_signer"              # signed by a key that is not the previous delegate
    UNKNOWN_ROOT = "unknown_root"              # chain root issuer is not a trust anchor
    EXPIRED = "expired"                        # a link or the proof is past its expiry
    NOT_YET_VALID = "not_yet_valid"            # iat in the future beyond clock skew, or nbf (if present) in the future
    SCOPE_WIDENED = "scope_widened"            # a hop widens any limit except expiry (tools, max_depth)
    EXPIRY_WIDENED = "expiry_widened"          # a hop outlives its parent
    BROKEN_LINK = "broken_link"                # parent hash or delegator/delegate mismatch
    DEPTH_EXCEEDED = "depth_exceeded"          # chain longer than the server or a link's max_depth allows
    REPLAYED = "replayed"                      # invocation proof nonce already seen
    TOOL_NOT_IN_SCOPE = "tool_not_in_scope"    # called tool not granted by the chain
    PROOF_NOT_BOUND = "proof_not_bound"        # proof does not bind this chain or these arguments
    WRONG_AUDIENCE = "wrong_audience"          # proof was made for a different server
    MALFORMED = "malformed"                    # missing or invalid fields, wrong types, wrong algorithm


class VerificationError(Exception):
    def __init__(self, code: ErrorCode, detail: str = ""):
        self.code = code
        self.detail = detail
        super().__init__(f"{code.value}: {detail}" if detail else code.value)
