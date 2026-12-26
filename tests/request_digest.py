"""The request digest key and the digests of a request's payload and input,
made from the letters of pox-smart-contract-litvm spec proof-tags.json
(requestDigestKey.steps, digest.rule) over hmac and hashlib alone, as a
runner writes a request's checksums. The orders of the tests take their
checksums from here; tests/test_task_digest.py holds both functions to the
file's vectors."""
import hashlib
import hmac

LABELS = {"payload": "ecld-s2-request-payload-digest", "input": "ecld-s2-request-input-digest"}


def _hmac_sha256(key, message):
    return hmac.new(key, message, hashlib.sha256).digest()


def request_digest_key(challenge):
    """(PRK, K) of the client challenge's bytes `challenge`: PRK =
    HMAC-SHA-256(32 zero bytes, the challenge's bytes), then the request
    digest key K = HMAC-SHA-256(PRK, "ecld-s2-request-digest-key" || 0x00 ||
    0x01)."""
    prk = _hmac_sha256(bytes(32), challenge)
    return prk, _hmac_sha256(prk, b"ecld-s2-request-digest-key" + b"\x00" + b"\x01")


def request_digest(key, role, plaintext):
    """The digest of `plaintext` (a text or its bytes) of `role` ("payload"
    or "input") under `key`, 64 lower-case hex digits: HMAC-SHA-256(key, the
    role's label || 0x00 || the plaintext)."""
    data = plaintext.encode("utf-8") if isinstance(plaintext, str) else bytes(plaintext)
    return _hmac_sha256(key, LABELS[role].encode("ascii") + b"\x00" + data).hex()
