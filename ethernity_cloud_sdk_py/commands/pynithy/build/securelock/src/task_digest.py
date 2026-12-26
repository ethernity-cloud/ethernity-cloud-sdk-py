"""The digests of a request's payload and input (pox-smart-contract-litvm
spec proof-tags.json requestDigestKey, digest; reserved-prefixes.json
requestStrings) under the request digest key task.securelock carries
(suite2_handover.read_task).

A digest is HMAC-SHA-256(key, message), all 32 bytes, 64 lower-case hex
digits in a request's string; its message is the label of the file's role,
one byte 0x00 and the plaintext's bytes, last, so that it is made in one
pass over the plaintext in pieces; the label and 0x00 alone where the
plaintext is empty. The securelock derives no key and makes no digest of a
result.
"""

import hashlib
import hmac
import re

# The label of the digest of a request's file by the file's role, each with
# its 0x00 (spec proof-tags.json labels).
REQUEST_LABELS = {
    "payload": b"ecld-s2-request-payload-digest\x00",
    "input": b"ecld-s2-request-input-digest\x00",
}
# A request's checksum as models.Suite2Metadata holds it.
CHECKSUM_FORM = re.compile(r"[0-9a-f]{64}")


def request_digest(key, role: str):
    """The digest of a request's file of `role` ("payload" or "input") under
    the request digest key `key`, a bytearray or bytes: an HMAC-SHA-256 begun
    with the role's label and 0x00, to be fed the plaintext's bytes in order
    (update) and read once (digest, its 32 bytes). Another role raises
    ValueError."""
    label = REQUEST_LABELS.get(role)
    if label is None:
        raise ValueError(f"a request's file is the payload or the input, not {role}")
    return hmac.new(key, label, hashlib.sha256)


def checksum_holds(checksum, digest: bytes) -> bool:
    """Whether `checksum`, a request's checksum of 64 lower-case hex digits,
    gives the 32 bytes of `digest`, compared in constant time
    (hmac.compare_digest); False for any other checksum, None among them."""
    if not isinstance(checksum, str) or not CHECKSUM_FORM.fullmatch(checksum):
        return False
    return hmac.compare_digest(bytes.fromhex(checksum), digest)
