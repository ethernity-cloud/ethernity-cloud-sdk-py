"""The securelock's suite-2 key exchange: MLKEM1024-P384 (HPKE kem_id 0x0051)
of draft-ietf-hpke-pq-05, by the CG framework of draft-irtf-cfrg-hybrid-kems-12
with draft-irtf-cfrg-concrete-hybrid-kems (pox-smart-contract-litvm spec
key-set.json, suite2-envelope.json, handover.json), held as the Python
trustedzone holds it (etny-pynithy v3/build/trustedzone/src/suite2_kem.py).

The securelock's key is the 32-byte seed of its session's secret of kind
hybrid-kem-seed and key type MLKEM1024-P384, taken as the decapsulation key
(spec key-set.json value.seedRule, secret-kinds.json): SHAKE-256 of the seed
gives 112 bytes; the first 64 (d, then z) give the ML-KEM-1024 key pair of
ML-KEM.KeyGen_internal(d, z) and the last 48, unsigned big-endian, the P-384
scalar, which is 1 to n - 1. A public key is the ML-KEM-1024 encapsulation
key (1,568 bytes) and the uncompressed P-384 point (97); a ciphertext (enc)
is the ML-KEM-1024 ciphertext (1,568 bytes) and the sender's uncompressed
P-384 point (97); the shared secret is SHA3-256 of the ML-KEM shared secret,
the x-coordinate of the ECDH point, the sender's point, the recipient's
point and the label "MLKEM1024-P384".

The securelock opens task.securelock under its own key (decapsulate) and
seals its ready object to the trustedzone's key (encapsulate). The enclave's
code reaches the KEM through key_pair(seed), decapsulate(private_key, enc)
and encapsulate(public_key); PycaKem implements them over pyca/cryptography
(MLKEM1024PrivateKey.from_seed_bytes and decapsulate,
MLKEM1024PublicKey.from_public_bytes and encapsulate, from cryptography
47.0.0; P-384 derive_private_key, generate_private_key and ECDH), its
encapsulation's randomness from the platform's cryptographic source.
SHAKE-256 and SHA3-256 are hashlib's. The sizes of a public key are
suite2_key_set's.
"""

import hashlib
from typing import NamedTuple

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, mlkem

from suite2_key_set import MLKEM1024_KEY_BYTES, P384_POINT_BYTES, PUBLIC_KEY_BYTES

SEED_BYTES = 32
MLKEM1024_CIPHERTEXT_BYTES = 1568
ENC_BYTES = MLKEM1024_CIPHERTEXT_BYTES + P384_POINT_BYTES

LABEL = b"MLKEM1024-P384"

# The order of P-384's base point (FIPS 186-5; SEC 2 secp384r1).
P384_N = int("ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
             "581a0db248b0a77aecec196accc52973", 16)


def expand_seed(seed: bytes):
    """(the ML-KEM-1024 seed d || z, the P-384 scalar) of a 32-byte
    MLKEM1024-P384 decapsulation key. Raises ValueError for a seed of
    another length, and for one whose 48 scalar bytes are 0 or not below the
    group order (the one candidate of the CG framework's rejection
    sampling)."""
    if len(seed) != SEED_BYTES:
        raise ValueError(f"a hybrid-kem-seed is {SEED_BYTES} bytes")
    expanded = hashlib.shake_256(seed).digest(112)
    scalar = int.from_bytes(expanded[64:], "big")
    if not 0 < scalar < P384_N:
        raise ValueError("the seed gives no P-384 scalar")
    return expanded[:64], scalar


def shared_secret(pq_secret: bytes, ecdh_x: bytes, sender_point: bytes, recipient_point: bytes) -> bytes:
    """The MLKEM1024-P384 shared secret from its parts (the CG combiner)."""
    return hashlib.sha3_256(pq_secret + ecdh_x + sender_point + recipient_point + LABEL).digest()


def _point(private_key) -> bytes:
    return private_key.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


class PrivateKey(NamedTuple):
    """An MLKEM1024-P384 decapsulation key as PycaKem holds it: the ML-KEM-1024
    key, the P-384 key and the P-384 key's uncompressed point."""
    mlkem: object
    p384: object
    point: bytes


class PycaKem:
    """MLKEM1024-P384 over pyca/cryptography."""

    def key_pair(self, seed: bytes):
        """(private key, the 1,665-byte public key) of the decapsulation key
        `seed`, 32 bytes."""
        mlkem_seed, scalar = expand_seed(seed)
        mlkem_key = mlkem.MLKEM1024PrivateKey.from_seed_bytes(mlkem_seed)
        p384_key = ec.derive_private_key(scalar, ec.SECP384R1())
        point = _point(p384_key)
        return PrivateKey(mlkem_key, p384_key, point), mlkem_key.public_key().public_bytes_raw() + point

    def decapsulate(self, private_key: PrivateKey, enc: bytes) -> bytes:
        """The 32-byte shared secret of the 1,665-byte ciphertext `enc`, whose
        P-384 point is valid, for `private_key`."""
        if len(enc) != ENC_BYTES:
            raise ValueError(f"an MLKEM1024-P384 ciphertext is {ENC_BYTES} bytes")
        sender_point = bytes(enc[MLKEM1024_CIPHERTEXT_BYTES:])
        pq_secret = private_key.mlkem.decapsulate(bytes(enc[:MLKEM1024_CIPHERTEXT_BYTES]))
        sender = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), sender_point)
        ecdh_x = private_key.p384.exchange(ec.ECDH(), sender)
        return shared_secret(pq_secret, ecdh_x, sender_point, private_key.point)

    def encapsulate(self, public_key: bytes):
        """(enc, shared secret) of an encapsulation to the 1,665-byte public
        key `public_key`, its randomness from the platform's cryptographic
        source."""
        if len(public_key) != PUBLIC_KEY_BYTES:
            raise ValueError(f"an MLKEM1024-P384 public key is {PUBLIC_KEY_BYTES} bytes")
        recipient_point = bytes(public_key[MLKEM1024_KEY_BYTES:])
        pq_secret, pq_ciphertext = mlkem.MLKEM1024PublicKey.from_public_bytes(
            bytes(public_key[:MLKEM1024_KEY_BYTES])).encapsulate()
        ephemeral = ec.generate_private_key(ec.SECP384R1())
        sender_point = _point(ephemeral)
        ecdh_x = ephemeral.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP384R1(), recipient_point))
        return pq_ciphertext + sender_point, shared_secret(pq_secret, ecdh_x, sender_point, recipient_point)


# The implementation the enclave runs.
KEM = PycaKem()
