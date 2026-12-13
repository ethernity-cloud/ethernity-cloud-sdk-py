"""HPKE's key schedule in the modes the securelock's seals take:
draft-ietf-hpke-hpke-03 sections 5.1, 5.1.2 and 5.3 (the formula of RFC 9180
section 5.1), mode base (0x00) for task.securelock and mode PSK (0x01) for the
ready object, with KDF HKDF-SHA384 (kdf_id 0x0002) and AEAD AES-256-GCM
(aead_id 0x0002), for the KEM of suite2_kem (pox-smart-contract-litvm spec
suite2-envelope.json seal, handover.json).

A context is the key, the base nonce and the exporter secret; Export(context,
exporter_context, L) is LabeledExpand(exporter_secret, "sec",
exporter_context, L). HKDF's Extract and Expand (RFC 5869) are HMAC-SHA384 of
hashlib and hmac. The AEAD's sizes: a 32-byte key (NK), a 12-byte nonce (NN),
a 16-byte tag (NT).
"""

import hashlib
import hmac
import struct
from typing import NamedTuple

KDF_HKDF_SHA384 = 0x0002
AEAD_AES_256_GCM = 0x0002
MODE_BASE = 0x00
MODE_PSK = 0x01
NH = 48
NK = 32
NN = 12
NT = 16


class Context(NamedTuple):
    """An HPKE context's secrets: the AEAD key, the base nonce and the
    exporter secret."""
    kem_id: int
    key: bytes
    base_nonce: bytes
    exporter_secret: bytes


def suite_id(kem_id: int) -> bytes:
    """"HPKE" and the KEM, KDF and AEAD identifiers, two bytes each."""
    return b"HPKE" + struct.pack(">HHH", kem_id, KDF_HKDF_SHA384, AEAD_AES_256_GCM)


def _extract(salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt, ikm, hashlib.sha384).digest()


def _expand(prk: bytes, info: bytes, length: int) -> bytes:
    out = b""
    block = b""
    counter = 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([counter]), hashlib.sha384).digest()
        out += block
        counter += 1
    return out[:length]


def labeled_extract(kem_id: int, salt: bytes, label: bytes, ikm: bytes) -> bytes:
    return _extract(salt, b"HPKE-v1" + suite_id(kem_id) + label + ikm)


def labeled_expand(kem_id: int, prk: bytes, label: bytes, info: bytes, length: int) -> bytes:
    return _expand(prk, struct.pack(">H", length) + b"HPKE-v1" + suite_id(kem_id) + label + info, length)


def key_schedule(kem_id: int, mode: int, shared_secret: bytes, info: bytes,
                 psk: bytes = b"", psk_id: bytes = b"") -> Context:
    """HPKE's KeySchedule for the KEM `kem_id`, its shared secret and `info`:
    in mode base `psk` and `psk_id` are empty, in mode PSK both are given.
    Raises ValueError for a mode and PSK inputs that do not agree."""
    if mode not in (MODE_BASE, MODE_PSK) or (mode == MODE_PSK) != bool(psk) or bool(psk) != bool(psk_id):
        raise ValueError("the mode and the PSK inputs do not agree")
    context = (bytes([mode]) + labeled_extract(kem_id, b"", b"psk_id_hash", psk_id)
               + labeled_extract(kem_id, b"", b"info_hash", info))
    secret = labeled_extract(kem_id, shared_secret, b"secret", psk)
    return Context(kem_id,
                   labeled_expand(kem_id, secret, b"key", context, NK),
                   labeled_expand(kem_id, secret, b"base_nonce", context, NN),
                   labeled_expand(kem_id, secret, b"exp", context, NH))


def export(context: Context, exporter_context: bytes, length: int) -> bytes:
    """Export(exporter_context, length) of `context`."""
    return labeled_expand(context.kem_id, context.exporter_secret, b"sec", exporter_context, length)


def message_nonce(base_nonce: bytes, seq: int) -> bytes:
    """The nonce of message `seq` of a context: base_nonce XOR seq, as 12
    bytes big-endian."""
    return bytes(a ^ b for a, b in zip(base_nonce, seq.to_bytes(NN, "big")))
