"""The answers of the CAS check of the template (securelock.py.tmpl
verify_cas_attestation and challenge_cas) the tests stand in: a member of
address CAS whose record in the ValidatorRegistry holds MRENCLAVE and
CERT_HASH, the quote of the session's environment (environment_quote) and
the member's REST port (Member); for a start the tests run on the road of
the CAS session, the variables of its environment (environment), the calls
of the ValidatorRegistry VALIDATORS (registry_calls) and of the key store it
names, KEY_STORE (key_store_calls)."""
import base64
import hashlib
import json

CAS = "0x" + "c4" * 20
MRENCLAVE = bytes(range(32))
CERT_HASH = hashlib.sha256(b"the member's certificate").digest()
SESSION = "ab" * 64
ENV_NONCE = "cd" * 16
# The ValidatorRegistry a start on the road of the CAS session bakes, the key
# store its keyStore() names, the member's record there and its endpoints.
VALIDATORS = "0x" + "be" * 20
KEY_STORE = "0x" + "5e" * 20
RECORD = (MRENCLAVE, CERT_HASH, True, 1, 1, 1, "0x" + "0e" * 20)
ENDPOINTS = ("/ip4/10.0.0.5/tcp/19767",)
# The session name the Image Registry holds of the trustedzone's image.
TRUSTEDZONE_SESSION = "tz-session"


def quote(report_data, debug=False):
    """A DCAP quote's bytes as the securelock reads them: ATTRIBUTES at 96,
    MRENCLAVE at 112, report_data at 368."""
    data = bytearray(48 + 384)
    data[96] = 0x02 if debug else 0x00
    data[112:144] = MRENCLAVE
    data[368:432] = report_data
    return bytes(data)


def environment_quote(debug=False):
    commitment = hashlib.sha256(SESSION.encode() + bytes.fromhex(ENV_NONCE) + bytes.fromhex(CAS[2:])
                                + CERT_HASH).digest()
    return quote(commitment + bytes.fromhex(CAS[2:]) + bytes(12), debug)


class Member:
    """The CAS member's REST port as bounded_http.exchange answers it:
    `answers` in turn, each a (status, body) or an exception; the status
    "quote" stands for the 200 of the quote that answers the request's
    nonce."""

    def __init__(self, answers):
        self.answers = list(answers)
        self.urls = []

    def exchange(self, url, method, headers, body, deadline_seconds, max_body_bytes=None, what=None):
        self.urls.append((url, deadline_seconds, max_body_bytes))
        answer = self.answers.pop(0)
        if isinstance(answer, Exception):
            raise answer
        if answer == "quote":
            request = json.loads(body)
            nonce = bytes.fromhex(request["nonce"])
            commitment = hashlib.sha256(SESSION.encode() + nonce + bytes.fromhex(CAS[2:]) + CERT_HASH).digest()
            env = hashlib.sha256(SESSION.encode() + bytes.fromhex(ENV_NONCE) + bytes.fromhex(CAS[2:])
                                 + CERT_HASH).digest()[:12]
            return 200, json.dumps({"quote": quote(commitment + bytes.fromhex(CAS[2:]) + env).hex()}).encode()
        return answer


def environment():
    """The variables the CAS session places in the environment of a start:
    the quote of its environment, its attestation session and the enclave's
    nonce."""
    return {"ECAS_CAS_QUOTE": base64.b64encode(environment_quote()).decode(), "ECAS_ATTEST_SESSION": SESSION,
            "ECAS_ENCLAVE_NONCE": ENV_NONCE}


def registry_calls():
    """The calls of VALIDATORS the CAS check and the key set's read make:
    CAS an active validator with RECORD, and KEY_STORE its key store."""
    return {"isValidator": lambda address: address.lower() == CAS, "validators": lambda address: RECORD,
            "keyStore": lambda: KEY_STORE}


def key_store_calls(key_set, key_set_value):
    """The calls of KEY_STORE: the member's endpoints as the template
    declares them, bytes each, and the members' record of a key set
    (identityKey) of key_set_value(), the value the Image Registry answers
    then: its keyVersion and digest (key_set, the securelock's
    suite2_key_set)."""
    def identity_key(name):
        value = bytes(key_set_value())
        return key_set.key_version(value), hashlib.sha256(value).digest(), 1
    return {"multiaddrsOf": lambda address: [ma.encode("utf-8") for ma in ENDPOINTS], "identityKey": identity_key}
