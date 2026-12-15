"""An image's suite-2 key set (pox-smart-contract-litvm spec key-set.json;
MATCHING-DESIGN.md D303, D308): the value an image's registrant writes into
the Image Registry beside its certificate, the harvest's line that gives out
the key, the keyless tests of a key and the readers' checks of a value
against the members' record of its digest. The securelock reads the
trustedzone's value with these checks; ecld-publish builds and checks its
securelock's value and reads the harvest with them. This module imports no
KEM: the publish runs it outside the enclave.

The value of suite 2, 1,677 bytes:

    "ECKS" (4) | form 0x01 | suite 0x02 | keyVersion (4, big-endian, >= 1)
    | kem_id 0x0051 (2) | the 1,665-byte MLKEM1024-P384 public key

The public key is the ML-KEM-1024 encapsulation key (1,568 bytes) and the
uncompressed P-384 point (97). The members record the value's SHA-256 under
the record's name, the image's session name followed by /keyset/2, at the
value's keyVersion. The checks, in their order, the first failure ending
them:

    K1  the value is empty: the image holds no key set
    K2  1,677 bytes, ECKS, form 0x01, suite 0x02
    K3  kem_id 0x0051
    K4  the key's last 97 bytes a point on P-384, its first 1,536 bytes pass
        FIPS 203's modulus check
    K5  keyVersion is at least 1
    K6  the entry's session name is 1 to 247 bytes and holds no /
    K7a the key store holds no record at the record's name (version 0)
    K7b a record whose version is not keyVersion or whose key is not the 32
        bytes of SHA-256(value)

On the -unsafe road (an image of an -unsafe entry, which makes its own seed
from its measurement and has no record) a reader applies K1 to K5 alone.
"""

import hashlib
import re

KEM_MLKEM1024_P384 = 0x0051
MLKEM1024_KEY_BYTES = 1568
P384_POINT_BYTES = 97
PUBLIC_KEY_BYTES = MLKEM1024_KEY_BYTES + P384_POINT_BYTES
# ML-KEM-1024's rank: the encapsulation key's first 384 * 4 bytes are its
# coefficients.
MLKEM1024_RANK = 4
MLKEM_Q = 3329
# P-384 (FIPS 186-5; SEC 2 secp384r1): the field prime and the coefficient b
# (a is -3).
P384_P = 2 ** 384 - 2 ** 128 - 2 ** 96 + 2 ** 32 - 1
P384_B = int("b3312fa7e23ee7e4988e056be3f82d19181d9c6efe8141120314088f5013875a"
             "c656398d8a2ed19d2a85c8edd3ec2aef", 16)

MAGIC = b"ECKS"
FORM = 0x01
SUITE = 2
VALUE_BYTES = 4 + 1 + 1 + 4 + 2 + PUBLIC_KEY_BYTES
KEY_AT = 12
SESSION_NAME_MAX_BYTES = 247
RECORD_SUFFIX = "/keyset/2"
HARVEST_MARKER = "SUITE2_KEY:0051:"
HARVEST_LINE = re.compile(r"SUITE2_KEY:0051:([0-9a-f]{3330})")
# The readings of a harvest (spec key-set.json harvest.whys).
HARVEST_NONE = "none"
HARVEST_FORM = "form"
HARVEST_TWO_KEYS = "twoKeys"


def p384_point_valid(point: bytes) -> bool:
    """True when `point` is 97 bytes: 0x04 and two coordinates below the
    field prime of a point on P-384."""
    if len(point) != P384_POINT_BYTES or point[0] != 0x04:
        return False
    x = int.from_bytes(point[1:49], "big")
    y = int.from_bytes(point[49:], "big")
    if x >= P384_P or y >= P384_P:
        return False
    return (y * y - (x * x * x - 3 * x + P384_B)) % P384_P == 0


def mlkem_modulus_valid(key: bytes) -> bool:
    """FIPS 203 section 7.2's modulus check of an ML-KEM-1024 encapsulation
    key: ByteEncode12(ByteDecode12(key[0:1536])) is key[0:1536], every 12-bit
    coefficient below q = 3,329. The 32 bytes after them are not tested."""
    coefficients = 384 * MLKEM1024_RANK
    if len(key) < coefficients:
        return False
    for i in range(0, coefficients, 3):
        first = key[i] | ((key[i + 1] & 0x0F) << 8)
        second = (key[i + 1] >> 4) | (key[i + 2] << 4)
        if first >= MLKEM_Q or second >= MLKEM_Q:
            return False
    return True


def build_value(public_key: bytes, key_version: int) -> bytes:
    """The value of suite 2 of the 1,665-byte `public_key` at `key_version`."""
    if len(public_key) != PUBLIC_KEY_BYTES:
        raise ValueError(f"a suite-2 public key is {PUBLIC_KEY_BYTES} bytes")
    return (MAGIC + bytes([FORM, SUITE]) + key_version.to_bytes(4, "big")
            + KEM_MLKEM1024_P384.to_bytes(2, "big") + public_key)


def key_version(value: bytes) -> int:
    return int.from_bytes(value[6:10], "big")


def public_key(value: bytes) -> bytes:
    return bytes(value[KEY_AT:KEY_AT + PUBLIC_KEY_BYTES])


def key_refusal(key: bytes):
    """K4 of a 1,665-byte public key, None where it passes."""
    if (len(key) != PUBLIC_KEY_BYTES or not p384_point_valid(key[MLKEM1024_KEY_BYTES:])
            or not mlkem_modulus_valid(key)):
        return "K4"
    return None


def value_refusal(value: bytes):
    """The first of K1 to K5 `value` fails, None where it passes them."""
    value = bytes(value)
    if not value:
        return "K1"
    if len(value) != VALUE_BYTES or value[:4] != MAGIC or value[4] != FORM or value[5] != SUITE:
        return "K2"
    if int.from_bytes(value[10:12], "big") != KEM_MLKEM1024_P384:
        return "K3"
    if key_refusal(public_key(value)) is not None:
        return "K4"
    if key_version(value) < 1:
        return "K5"
    return None


def record_name(session: str) -> str:
    """The name of the members' record of a session's key set."""
    return session + RECORD_SUFFIX


def session_refusal(session: str):
    """K6 of an entry's session name, None where it passes."""
    size = len(session.encode("utf-8"))
    if not 1 <= size <= SESSION_NAME_MAX_BYTES or "/" in session:
        return "K6"
    return None


def record_refusal(value: bytes, version: int, key: bytes):
    """K7 of `value` against the key store's answer at the record's name, the
    newest recorded `version` and its `key`: K7a for no record, K7b for a
    record of another version or another key; None where it passes."""
    if version == 0:
        return "K7a"
    if version != key_version(value) or bytes(key) != hashlib.sha256(bytes(value)).digest():
        return "K7b"
    return None


def attested_refusal(value: bytes, session: str, read_record):
    """The first of K1 to K7 `value` fails on the attested road, `session` the
    session name of its entry and read_record(name) the key store's answer
    (version, key) at a record's name, read only after K1 to K6 passed; None
    where it passes them."""
    why = value_refusal(value) or session_refusal(session)
    if why is not None:
        return why
    version, key = read_record(record_name(session))
    return record_refusal(value, version, key)


UNSAFE_NETWORK_SUFFIX = "_UNSAFE"
UNSAFE_NAME_SUFFIX = "-unsafe"
ROAD_UNSAFE = "unsafe"
ROAD_ATTESTED = "attested"


def road_of(network_type: str, trustedzone: str) -> str:
    """The road a runner or an SDK reads key sets on (spec key-set.json
    readers.unsafe): "unsafe" where the network type it is set to ends in
    _UNSAFE and the trustedzone's name in -unsafe, "attested" where neither
    does. Raises ValueError where one does and the other does not."""
    unsafe_network = network_type.endswith(UNSAFE_NETWORK_SUFFIX)
    unsafe_name = trustedzone.endswith(UNSAFE_NAME_SUFFIX)
    if unsafe_name and not unsafe_network:
        raise ValueError("an -unsafe trustedzone on a network type without _UNSAFE")
    if unsafe_network and not unsafe_name:
        raise ValueError("a trustedzone without -unsafe on a network type with _UNSAFE")
    return ROAD_UNSAFE if unsafe_network else ROAD_ATTESTED


def harvest_line(key: bytes) -> str:
    """The harvest's line of a 1,665-byte public key."""
    return HARVEST_MARKER + bytes(key).hex()


def read_harvest(output: str):
    """(key, why) of an enclave's output at the harvest (spec key-set.json
    harvest.readerRule): the key as its 3,330 lower-case hex digits and why
    None, where a line holds the marker SUITE2_KEY:0051: followed by exactly
    those digits to the line's end, whatever stands before the marker, a CR
    at the line's end dropped, and every such line holds the same digits;
    else no key and why: "form" for the marker followed by anything else,
    "twoKeys" for two such lines of different digits, "none" for no
    marker."""
    keys = []
    for line in output.split("\n"):
        if line.endswith("\r"):
            line = line[:-1]
        at = line.find(HARVEST_MARKER)
        if at < 0:
            continue
        match = HARVEST_LINE.fullmatch(line[at:])
        if match is None:
            return None, HARVEST_FORM
        keys.append(match.group(1))
    if not keys:
        return None, HARVEST_NONE
    if len(set(keys)) > 1:
        return None, HARVEST_TWO_KEYS
    return keys[0], None
