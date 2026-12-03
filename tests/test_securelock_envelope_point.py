"""The securelock opens an envelope (etny_crypto's ECIES on P-384: an
ephemeral point, ECDH with the identity key, AES-256-GCM) only when the
ephemeral point is a point of secp384r1: both coordinates integers in [0, p)
and the curve equation holding. The envelopes are sealed by etny_crypto's
encrypt_with_pub_key and encrypted_data_to_base64_json to a fixed identity
key under a fixed ephemeral scalar, then their point is changed, and they are
opened by the template's __get_file_content_and_decrypt over a store holding
them, with tinyec's scalar multiplication recorded. A valid envelope opens
with one multiplication, of its ephemeral point. A point off the curve (the
valid x with y + 1), x equal to p (with y the square root of b, which the
curve equation modulo p admits), a negative y (y - p, which it admits as
well) and (0, 0) are each refused with the trustedzone's error before any
multiplication. The encoding holds an affine (x, y) alone: it has no point
at infinity."""
import base64
import hashlib
import json
import sys
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from tinyec import ec as tinyec_ec

from tests.f_session_support import SRC
from tests.test_f_securelock_boot import _compile

REFUSED = r"^ECIES public point rejected: not on secp384r1$"
BUCKET = "etny-suite-v3"
OBJECT = "payload.securelock"
PLAINTEXT = "the payload of order 4101"
IDENTITY_SEED = b"the securelock identity key of the envelope point test"
EPHEMERAL_SEED = b"the ephemeral key of the envelope point test"
CASES = ("off the curve", "x equal to p", "a negative y", "(0, 0)")


def _scalar(seed, n):
    """A fixed scalar in [1, n) from `seed`."""
    return int.from_bytes(hashlib.sha384(seed).digest(), "big") % (n - 1) + 1


class _Store:
    """SwiftStreamService.get_file_content over a dict: (True, the text) or
    (False, None)."""

    def __init__(self):
        self.objects = {}

    def get_file_content(self, bucket, name):
        text = self.objects.get((bucket, name))
        return text is not None, text


@pytest.fixture
def opener(monkeypatch):
    monkeypatch.syspath_prepend(str(SRC))
    monkeypatch.delitem(sys.modules, "etny_crypto", raising=False)
    import etny_crypto

    crypto = etny_crypto.etny_crypto
    curve = crypto.curve
    identity = ec.derive_private_key(_scalar(IDENTITY_SEED, curve.field.n), ec.SECP384R1())
    key_pem = identity.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                     serialization.NoEncryption())
    public_pem = identity.public_key().public_bytes(serialization.Encoding.PEM,
                                                    serialization.PublicFormat.SubjectPublicKeyInfo)
    ephemeral = _scalar(EPHEMERAL_SEED, curve.field.n)
    monkeypatch.setattr(etny_crypto, "secrets", SimpleNamespace(randbelow=lambda bound: ephemeral))
    sealed = crypto.encrypted_data_to_base64_json(
        crypto.encrypt_with_pub_key(public_pem, PLAINTEXT.encode("utf-8")))
    envelope = json.loads(base64.b64decode(sealed).decode("utf-8"))
    point = ephemeral * curve.g
    assert (int(envelope["x"], 16), int(envelope["y"], 16)) == (point.x, point.y)

    multiplied = []
    multiply = tinyec_ec.Point.__mul__

    def recorded(self, scalar):
        multiplied.append((self.x, self.y))
        return multiply(self, scalar)

    monkeypatch.setattr(tinyec_ec.Point, "__mul__", recorded)

    cls = _compile(["__get_file_content_and_decrypt", "__get_file_content"], namespace={"crypto": crypto})
    app = cls.__new__(cls)
    app.etny_bucket = BUCKET
    app.private_key_pem = key_pem
    app.swift_stream_service = _Store()

    def open_envelope(fields):
        app.swift_stream_service.objects[(BUCKET, OBJECT)] = base64.b64encode(
            json.dumps(fields).encode("utf-8")).decode("ascii")
        return app._EtnySecureLock__get_file_content_and_decrypt(OBJECT)

    return SimpleNamespace(open=open_envelope, envelope=envelope, x=point.x, y=point.y, curve=curve,
                           multiplied=multiplied)


def _changed_points(opener):
    """The four refused points by case, built from the envelope's (x, y)."""
    p, b = opener.curve.field.p, opener.curve.b
    root_b = pow(b, (p + 1) // 4, p)
    assert root_b * root_b % p == b
    return {
        "off the curve": (opener.x, opener.y + 1),
        "x equal to p": (p, root_b),
        "a negative y": (opener.x, opener.y - p),
        "(0, 0)": (0, 0),
    }


def test_a_valid_envelope_opens_with_one_multiplication_of_its_point(opener):
    assert opener.open(opener.envelope) == PLAINTEXT
    assert opener.multiplied == [(opener.x, opener.y)]


def test_the_curve_equation_modulo_p_admits_the_coordinates_outside_the_field_alone(opener):
    points = _changed_points(opener)
    on_curve = {case: opener.curve.on_curve(*points[case]) for case in CASES}
    assert on_curve == {"off the curve": False, "x equal to p": True, "a negative y": True, "(0, 0)": False}


@pytest.mark.filterwarnings("ignore:Point .* is not on curve:UserWarning")
@pytest.mark.parametrize("case", CASES)
def test_an_envelope_whose_point_is_not_on_secp384r1_is_refused_before_any_multiplication(opener, case):
    x, y = _changed_points(opener)[case]
    with pytest.raises(ValueError, match=REFUSED):
        opener.open(dict(opener.envelope, x=hex(x), y=hex(y)))
    assert opener.multiplied == []
