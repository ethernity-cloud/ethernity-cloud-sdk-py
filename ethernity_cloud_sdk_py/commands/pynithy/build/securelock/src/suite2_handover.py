"""The hand-over of suite 2 at the securelock (pox-smart-contract-litvm spec
handover.json): both enclaves proved, no signature carried between them.

- task.securelock, from the trustedzone: an envelope ECE2 (spec
  suite2-envelope.json) of kind 0x05, mode base, orderId the order, sealed to
  the securelock's suite-2 key, one message. The securelock opens it with the
  opener's tests in their order and reads its plaintext, the members
  {"order_id":<n>,"challenge":"<the enclave challenge>","caller":"0x<40
  lower-case hex>","handover":3,"commits":<c>,"new_keys":<k>,
  "request_digest_key":"<64 lower-case hex>"} in this order with no white
  space, c and k the commits and new keys the purchase declares, plain
  decimals of 0 to 256, and the last the request digest key of the order's
  client challenge (spec proof-tags.json requestDigestKey), whose digits are
  read byte by byte. From its context psk = Export("ecld-s2-handover-psk"
  0x00, 48), and psk_id = "ecld-s2-handover" 0x00 || SHA-256 of the bytes of
  task.securelock as the securelock read them.
- The ready object, to the trustedzone: an envelope ECE2 of kind 0x06, mode
  PSK, orderId the order, sealed to the trustedzone's suite-2 key (its key
  set in the Image Registry, keyVersion that set's) by SetupPSKS with psk and
  psk_id, one message; its plaintext the ready object of the heartbeat
  (spec heartbeat.json ready). From its context Kf = Export(
  "ecld-s2-handover-forward" 0x00, 32) and Kb = Export(
  "ecld-s2-handover-back" 0x00, 32), held in memory alone.
- Every later object, in either direction, is an ECH2 object: "ECH2", the
  format 0x01, the direction (0x01 the trustedzone to the securelock under
  Kf, 0x02 the securelock to the trustedzone under Kb), the length n of the
  name (1 to 255), the object's store name (ASCII), the counter (8 bytes,
  the count of objects its writer sealed before it in this direction), ctLen
  (4 bytes, the plaintext's length and 16 for each chunk) and the chunks:
  AES-256-GCM of 1,048,576-byte chunks, the last of 1 to 1,048,576 (an empty
  plaintext one empty chunk), each under the nonce counter (8) || the chunk's
  number from 0 (4) and the associated data of the object's bytes 0 to 18 + n
  and one byte, 0x01 on the last chunk and 0x00 on every other.
- The clock (spec handover.json clock), the trustedzone's forward object
  written directly before the payload: {"order_id":<n>,"block":<n>,"hash":
  "<64 lower-case hex>"}, these members in this order with no white space,
  order_id the order and block plain decimals of at most 2^53 - 1, hash the
  block's without 0x. The mark (started), the securelock's first back
  object, so of counter 0: the clock's bytes as the securelock read them,
  sealed once and put directly before the program runs.
- The config (spec handover.json objects.plaintexts.config), the
  trustedzone's forward object of a session, before the clock:
  {"order_id":<n>,"close_after_seconds":<s>,"max_messages":<n>}, these
  members in this order with no white space, plain decimals of at most
  2^53 - 1, order_id the order.

The envelope's info is "ecld-s2-seal" 0x00, the chain id (32 bytes), the PoX
(20) and the envelope's bytes 0 to 24: 90 bytes; its associated data its
header, bytes 0 to 30.
"""

import hashlib
import json
import re
import struct
from typing import NamedTuple

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

import suite2_hpke
import suite2_kem
from suite2_key_set import KEM_MLKEM1024_P384, P384_POINT_BYTES, p384_point_valid

ENVELOPE_MAGIC = b"ECE2"
ENVELOPE_FORMAT = 0x01
HEADER_BYTES = 31
KIND_TASK = 0x05
KIND_READY = 0x06
# The mode of each of the envelope's six kinds (spec suite2-envelope.json
# kinds): 0x01 (PSK) for the ready object, kind 0x06; 0x00 for every other.
MODE_OF_KIND = {0x01: suite2_hpke.MODE_BASE, 0x02: suite2_hpke.MODE_BASE, 0x03: suite2_hpke.MODE_BASE,
                0x04: suite2_hpke.MODE_BASE, KIND_TASK: suite2_hpke.MODE_BASE, KIND_READY: suite2_hpke.MODE_PSK}
# The opener's tests in their order (spec suite2-envelope.json opener.tests)
# that an envelope of kind 0x05 or 0x06, one message, can fail.
OPENER_TESTS = ("form", "suite", "kind", "orderId", "lengths", "point", "aead")

SEAL_LABEL = b"ecld-s2-seal\x00"
HANDOVER_LABEL = b"ecld-s2-handover\x00"
PSK_LABEL = b"ecld-s2-handover-psk\x00"
FORWARD_LABEL = b"ecld-s2-handover-forward\x00"
BACK_LABEL = b"ecld-s2-handover-back\x00"
PSK_BYTES = 48
DIRECTION_KEY_BYTES = 32

OBJECT_MAGIC = b"ECH2"
OBJECT_FORMAT = 0x01
FORWARD = 0x01
BACK = 0x02
CHUNK_BYTES = 1048576
# The ECH2 reading's tests in their order (spec handover.json objects.reading).
OBJECT_TESTS = ("form", "direction", "name", "counter", "lengths", "aead")

# The members of task.securelock's plaintext in their order (spec
# handover.json task.rule).
TASK_KEYS = ["order_id", "challenge", "caller", "handover", "commits", "new_keys", "request_digest_key"]
# The last member with the plaintext's end: ,"request_digest_key":" (23
# bytes), the key's 32 bytes as 64 lower-case hex digits, and "} (2 bytes),
# 89 bytes in all.
KEY_MEMBER_HEAD = b',"request_digest_key":"'
KEY_MEMBER_TAIL = b'"}'
REQUEST_DIGEST_KEY_BYTES = 32
KEY_MEMBER_BYTES = len(KEY_MEMBER_HEAD) + 2 * REQUEST_DIGEST_KEY_BYTES + len(KEY_MEMBER_TAIL)
# The refusal of a plaintext that does not end with that member.
KEY_MEMBER_REFUSED = ("task.securelock does not end with its last member, request_digest_key of 64 lower-case hex "
                      "digits, with no white space")
TASK_HANDOVER = 3
CALLER_FORM = re.compile(r"0x[0-9a-f]{40}")
# The most commits and new keys task.securelock declares (spec handover.json
# task.rule).
DECLARED_MAX = 256

# The clock's plaintext (spec handover.json clock.plaintext): order_id and
# block plain decimals, hash 64 lower-case hex digits, nothing else.
CLOCK_FORM = re.compile(rb'\{"order_id":(0|[1-9][0-9]*),"block":(0|[1-9][0-9]*),"hash":"[0-9a-f]{64}"\}')
# The largest order_id and block of a clock's plaintext, and the largest
# number of a config's.
CLOCK_NUMBER_MAX = 2 ** 53 - 1
# The config's plaintext (spec handover.json objects.plaintexts.config):
# three plain decimals, nothing else.
CONFIG_FORM = re.compile(
    rb'\{"order_id":(0|[1-9][0-9]*),"close_after_seconds":(0|[1-9][0-9]*),"max_messages":(0|[1-9][0-9]*)\}')


class EnvelopeRefused(ValueError):
    """An envelope that does not open; `why` is the first test of
    OPENER_TESTS it fails."""

    def __init__(self, why):
        super().__init__(f"the envelope does not open ({why})")
        self.why = why


class TaskRefused(ValueError):
    """A task.securelock that opened and whose plaintext is not the form of
    handover.json task.rule for this order."""


class ObjectRefused(ValueError):
    """An ECH2 object that does not open; `why` is the first test of
    OBJECT_TESTS it fails."""

    def __init__(self, name, why):
        super().__init__(f"{name} does not open ({why})")
        self.why = why


class ClockRefused(ValueError):
    """A clock object that opened and whose plaintext is not the form of
    handover.json clock.plaintext for this order."""


class ConfigRefused(ValueError):
    """A config object that opened and whose plaintext is not the form of
    handover.json objects.plaintexts.config for this order."""


class TaskBinding(NamedTuple):
    """What task.securelock binds the order to: the order, the enclave
    challenge the trustedzone drew, the task caller, the commits and new
    keys the purchase declares, and the request digest key, a bytearray of
    its 32 bytes, which the caller zeroes."""
    order_id: int
    challenge: str
    caller: str
    commits: int
    new_keys: int
    request_digest_key: bytearray


class SessionConfig(NamedTuple):
    """A session's config: the seconds to its close point and the most
    messages it takes."""
    close_after_seconds: int
    max_messages: int


class StoreNames(NamedTuple):
    """The store names of the hand-over's objects; session_input and
    session_output take the object's number."""
    task: str
    ready: str
    payload: str
    input: str
    session_config: str
    session_input: str
    session_control: str
    clock: str
    session_ready: str
    session_output: str
    result: str
    result_code: str
    started: str


def store_names() -> StoreNames:
    """The names under which the Python trustedzone (etny-pynithy) and this
    securelock store the hand-over's objects: the Python stack's names (spec
    handover.json objects.names.pynithy and ready.names.pynithy; the
    trustedzone's objects for the securelock with the suffix .securelock,
    the securelock's bare); the clock's and the mark's are handover.json
    clock.names.pynithy and started.names.pynithy. The securelock reads no
    object under another name."""
    return StoreNames(
        task="task.securelock",
        ready="securelock.ready",
        payload="payload.securelock",
        input="input.securelock",
        session_config="session.config.securelock",
        session_input="session.input.{}.securelock",
        session_control="session.control.securelock",
        clock="task.clock.securelock",
        session_ready="session.ready",
        session_output="session.output.{}",
        result="result.trustedzone",
        result_code="result_code.trustedzone",
        started="run.started",
    )


NAMES = store_names()


def envelope_header(kind: int, key_version: int, order_id: int, ct_len: int) -> bytes:
    """The 31-byte header of an envelope of `kind`, its mode the kind's."""
    return ENVELOPE_MAGIC + struct.pack(
        ">BHHHBBIQHI", ENVELOPE_FORMAT, KEM_MLKEM1024_P384, suite2_hpke.KDF_HKDF_SHA384,
        suite2_hpke.AEAD_AES_256_GCM, MODE_OF_KIND[kind], kind, key_version, order_id, suite2_kem.ENC_BYTES, ct_len)


def seal_info(chain_id: int, pox: str, header: bytes) -> bytes:
    """The 90-byte info of an envelope of kind 0x05 or 0x06: "ecld-s2-seal"
    0x00, the chain id (32 bytes, unsigned big-endian), the PoX's address
    `pox` (20) and the header's bytes 0 to 24."""
    return SEAL_LABEL + chain_id.to_bytes(32, "big") + bytes.fromhex(pox[2:]) + bytes(header[:25])


def _keyless_refusal(envelope: bytes, kind: int, order_id: int):
    if len(envelope) < HEADER_BYTES or envelope[:4] != ENVELOPE_MAGIC or envelope[4] != ENVELOPE_FORMAT:
        return "form"
    kem_id, kdf_id, aead_id = struct.unpack(">HHH", envelope[5:11])
    if (kem_id != KEM_MLKEM1024_P384 or kdf_id != suite2_hpke.KDF_HKDF_SHA384
            or aead_id != suite2_hpke.AEAD_AES_256_GCM or envelope[11] != MODE_OF_KIND.get(envelope[12])):
        return "suite"
    if envelope[12] != kind:
        return "kind"
    if int.from_bytes(envelope[17:25], "big") != order_id:
        return "orderId"
    enc_len, ct_len = struct.unpack(">HI", envelope[25:31])
    if enc_len != suite2_kem.ENC_BYTES or len(envelope) != HEADER_BYTES + enc_len + ct_len:
        return "lengths"
    if not p384_point_valid(envelope[HEADER_BYTES + enc_len - P384_POINT_BYTES:HEADER_BYTES + enc_len]):
        return "point"
    return None


def open_envelope(envelope: bytes, kind: int, order_id: int, private_key, chain_id: int, pox: str,
                  psk: bytes = b"", psk_id: bytes = b"", kem=suite2_kem.KEM):
    """(plaintext, context) of `envelope` read as an object of `kind` (0x05 or
    0x06, one message) for `order_id`, opened under `private_key`, a key of
    kem.key_pair, in the order of OPENER_TESTS: the tests that need no key,
    then the decapsulation, the key schedule (mode PSK with `psk` and
    `psk_id` for kind 0x06) and the AEAD. Raises EnvelopeRefused at the first
    test that fails."""
    envelope = bytes(envelope)
    why = _keyless_refusal(envelope, kind, order_id)
    if why is not None:
        raise EnvelopeRefused(why)
    header = envelope[:HEADER_BYTES]
    enc = envelope[HEADER_BYTES:HEADER_BYTES + suite2_kem.ENC_BYTES]
    context = suite2_hpke.key_schedule(KEM_MLKEM1024_P384, MODE_OF_KIND[kind],
                                       kem.decapsulate(private_key, enc), seal_info(chain_id, pox, header),
                                       psk, psk_id)
    try:
        plaintext = AESGCM(context.key).decrypt(context.base_nonce,
                                                envelope[HEADER_BYTES + suite2_kem.ENC_BYTES:], header)
    except InvalidTag:
        raise EnvelopeRefused("aead") from None
    return plaintext, context


def seal_envelope(public_key: bytes, kind: int, key_version: int, order_id: int, plaintext: bytes,
                  chain_id: int, pox: str, psk: bytes = b"", psk_id: bytes = b"", kem=suite2_kem.KEM):
    """(envelope, context) of `plaintext` sealed as one message of `kind`
    (0x05 or 0x06) to `public_key` at `key_version`, the encapsulation's
    randomness kem.encapsulate's."""
    header = envelope_header(kind, key_version, order_id, len(plaintext) + suite2_hpke.NT)
    enc, secret = kem.encapsulate(public_key)
    context = suite2_hpke.key_schedule(KEM_MLKEM1024_P384, MODE_OF_KIND[kind], secret,
                                       seal_info(chain_id, pox, header), psk, psk_id)
    return header + enc + AESGCM(context.key).encrypt(context.base_nonce, plaintext, header), context


def _wipe(buffer: bytearray):
    """`buffer` overwritten with zeros in place."""
    buffer[:] = bytes(len(buffer))


def _request_digest_key_of(member: memoryview) -> bytearray:
    """The request digest key `member` carries, the last KEY_MEMBER_BYTES
    bytes of task.securelock's plaintext: KEY_MEMBER_HEAD, 64 lower-case hex
    digits and KEY_MEMBER_TAIL, each byte held as it stands. Each digit is
    read as a byte into a bytearray of the key's 32 bytes; no text and no
    bytes object of the digits or of the key is made. Raises TaskRefused for
    any other, the bytearray zeroed; its text quotes no byte of `member`."""
    tail = KEY_MEMBER_BYTES - len(KEY_MEMBER_TAIL)
    for at, byte in (*enumerate(KEY_MEMBER_HEAD), *enumerate(KEY_MEMBER_TAIL, tail)):
        if member[at] != byte:
            raise TaskRefused(KEY_MEMBER_REFUSED)
    key = bytearray(REQUEST_DIGEST_KEY_BYTES)
    for index in range(2 * REQUEST_DIGEST_KEY_BYTES):
        digit = member[len(KEY_MEMBER_HEAD) + index]
        if 48 <= digit <= 57:
            value = digit - 48
        elif 97 <= digit <= 102:
            value = digit - 87
        else:
            _wipe(key)
            raise TaskRefused(KEY_MEMBER_REFUSED)
        key[index // 2] = key[index // 2] << 4 | value
    return key


def read_task(plaintext: bytes, order_id: int) -> TaskBinding:
    """The task binding of task.securelock's plaintext: UTF-8, the members
    of TASK_KEYS in their order with no white space, order_id the order
    `order_id`, challenge a string of at least one character, caller 0x and
    40 lower-case hex digits, handover 3, commits and new_keys whole numbers
    of 0 to DECLARED_MAX, request_digest_key 64 lower-case hex digits. The
    last KEY_MEMBER_BYTES bytes are read through a memoryview, released
    before the answer (_request_digest_key_of); the bytes before them,
    closed with }, as the six members before the key (_members_before_key).
    Raises TaskRefused for any other, the request digest key zeroed."""
    if len(plaintext) <= KEY_MEMBER_BYTES:
        raise TaskRefused(f"task.securelock is of {KEY_MEMBER_BYTES} bytes or fewer: no member stands before "
                          "request_digest_key")
    before = len(plaintext) - KEY_MEMBER_BYTES
    with memoryview(plaintext) as view, view[before:] as member:
        key = _request_digest_key_of(member)
    try:
        return TaskBinding(*_members_before_key(plaintext[:before] + b"}", order_id), key)
    except BaseException:
        _wipe(key)
        raise


def _members_before_key(data: bytes, order_id: int) -> tuple:
    """(order_id, challenge, caller, commits, new_keys) of `data`, the
    members of TASK_KEYS before request_digest_key as a JSON object of their
    own, each held to its form (read_task). Raises TaskRefused for any
    other, with no other error chained to it."""
    text = task = None
    try:
        text = data.decode("utf-8")
        task = json.loads(text)
    except ValueError:
        # Refused below, outside this handler.
        pass
    if task is None:
        raise TaskRefused("task.securelock is not JSON of UTF-8 text")
    if not isinstance(task, dict) or list(task) != TASK_KEYS[:-1]:
        raise TaskRefused("task.securelock does not hold order_id, challenge, caller, handover, commits, new_keys "
                          "and request_digest_key in this order")
    if json.dumps(task, separators=(",", ":"), ensure_ascii=False) != text:
        raise TaskRefused("task.securelock is not compact JSON")
    if type(task["order_id"]) is not int or task["order_id"] != order_id:
        raise TaskRefused(f"task.securelock is not of order {order_id}")
    if not isinstance(task["challenge"], str) or not task["challenge"]:
        raise TaskRefused("task.securelock holds no enclave challenge")
    if not isinstance(task["caller"], str) or not CALLER_FORM.fullmatch(task["caller"]):
        raise TaskRefused("task.securelock's caller is not 0x and 40 lower-case hex digits")
    if type(task["handover"]) is not int or task["handover"] != TASK_HANDOVER:
        raise TaskRefused("task.securelock is not of hand-over 3")
    for name in ("commits", "new_keys"):
        if type(task[name]) is not int or not 0 <= task[name] <= DECLARED_MAX:
            raise TaskRefused(f"task.securelock's {name} is not a whole number of 0 to {DECLARED_MAX}")
    return task["order_id"], task["challenge"], task["caller"], task["commits"], task["new_keys"]


def session_config(plaintext: bytes, order_id: int) -> SessionConfig:
    """The config of a config object's plaintext, the bytes as the
    securelock read them: CONFIG_FORM, its numbers at most CLOCK_NUMBER_MAX,
    order_id the order `order_id`. Raises ConfigRefused for any other; its
    text quotes no byte of the plaintext."""
    form = CONFIG_FORM.fullmatch(bytes(plaintext))
    if form is None:
        raise ConfigRefused("the config is not of its form")
    digits = len(str(CLOCK_NUMBER_MAX))
    if any(len(number) > digits or int(number) > CLOCK_NUMBER_MAX for number in form.groups()):
        raise ConfigRefused("a number of the config is above 2^53 - 1")
    if int(form[1]) != order_id:
        raise ConfigRefused(f"the config is not of order {order_id}")
    return SessionConfig(int(form[2]), int(form[3]))


def clock_block(plaintext: bytes, order_id: int) -> int:
    """The block of a clock object's plaintext, the bytes as the securelock
    read them: CLOCK_FORM, order_id and block at most CLOCK_NUMBER_MAX,
    order_id the order `order_id`. Raises ClockRefused for any other; its
    text quotes no byte of the plaintext."""
    form = CLOCK_FORM.fullmatch(bytes(plaintext))
    if form is None:
        raise ClockRefused("the clock is not of its form")
    digits = len(str(CLOCK_NUMBER_MAX))
    if any(len(number) > digits or int(number) > CLOCK_NUMBER_MAX for number in form.groups()):
        raise ClockRefused("a number of the clock is above 2^53 - 1")
    if int(form[1]) != order_id:
        raise ClockRefused(f"the clock is not of order {order_id}")
    return int(form[2])


def open_task(envelope: bytes, order_id: int, private_key, chain_id: int, pox: str, kem=suite2_kem.KEM):
    """(binding, psk, psk_id) of task.securelock, `envelope` its bytes as the
    securelock read them, for the order `order_id`: the PSK and its id made
    first, the plaintext read last (read_task). Raises EnvelopeRefused or
    TaskRefused."""
    plaintext, context = open_envelope(envelope, KIND_TASK, order_id, private_key, chain_id, pox, kem=kem)
    psk = suite2_hpke.export(context, PSK_LABEL, PSK_BYTES)
    psk_id = HANDOVER_LABEL + hashlib.sha256(bytes(envelope)).digest()
    return read_task(plaintext, order_id), psk, psk_id


def seal_ready(public_key: bytes, key_version: int, order_id: int, plaintext: bytes, psk: bytes, psk_id: bytes,
               chain_id: int, pox: str, kem=suite2_kem.KEM):
    """(the ready object's envelope, Kf, Kb): `plaintext` sealed as kind 0x06
    in mode PSK to the trustedzone's `public_key` at `key_version`, and the
    two direction keys exported from its context."""
    envelope, context = seal_envelope(public_key, KIND_READY, key_version, order_id, plaintext,
                                      chain_id, pox, psk, psk_id, kem)
    return (envelope, suite2_hpke.export(context, FORWARD_LABEL, DIRECTION_KEY_BYTES),
            suite2_hpke.export(context, BACK_LABEL, DIRECTION_KEY_BYTES))


def _object_head(direction: int, name: str, counter: int, ct_len: int) -> bytes:
    name_bytes = name.encode("ascii")
    if not 1 <= len(name_bytes) <= 255:
        raise ValueError("an ECH2 object's name is 1 to 255 bytes")
    return (OBJECT_MAGIC + bytes([OBJECT_FORMAT, direction, len(name_bytes)]) + name_bytes
            + counter.to_bytes(8, "big") + ct_len.to_bytes(4, "big"))


def seal_object(key: bytes, direction: int, name: str, counter: int, plaintext: bytes) -> bytes:
    """The ECH2 object of `plaintext` under `key` in `direction`, its store
    name `name` and its writer's `counter`."""
    chunks = [plaintext[at:at + CHUNK_BYTES] for at in range(0, len(plaintext), CHUNK_BYTES)] or [b""]
    head = _object_head(direction, name, counter, len(plaintext) + suite2_hpke.NT * len(chunks))
    aead = AESGCM(key)
    return head + b"".join(
        aead.encrypt(counter.to_bytes(8, "big") + i.to_bytes(4, "big"), chunk,
                     head + bytes([1 if i == len(chunks) - 1 else 0]))
        for i, chunk in enumerate(chunks))


class ObjectOpener:
    """The opening of one ECH2 object read under `name` in `direction` with
    `key` as its bytes come, in pieces of any size (feed, then end), in the
    order of OBJECT_TESTS: the form, the direction, the name (n of 1 to 255
    and `name`), a counter above `last_counter`, the counter last taken
    under that name (None for none); the length 19 + n + ctLen, held to
    `stated`, the length the store's answer states (None where it states
    none), before a chunk is opened, and to the bytes the read gives: a byte
    past it, and an end before it, fail "lengths"; then every chunk in its
    order, opened before any of its bytes is taken (a last flag on another
    chunk than the last, an empty chunk other than the one chunk of an empty
    plaintext and a chunk shorter than its tag fail "aead"; an object of no
    chunk fails "lengths"). Raises ObjectRefused at the first test that
    fails. The plaintext's buffer, of its length, is made once the first
    chunk opened; the opener holds no more of the object's sealed bytes than
    one chunk's and the piece in hand. end() answers (plaintext, counter),
    the plaintext that buffer."""

    def __init__(self, key: bytes, direction: int, name: str, last_counter=None, stated=None):
        self._aead = AESGCM(key)
        self._direction = direction
        self._name = name
        self._last_counter = last_counter
        self._stated = stated
        # The object's bytes taken and not opened yet, and the count of the
        # bytes the read gave.
        self._pending = bytearray()
        self._given = 0
        # The head (19 + n bytes), its counter, ctLen and the object's
        # length, once read.
        self._head = None
        self._counter = None
        self._ct_len = None
        self._length = None
        # The number of the next chunk, the body's bytes opened, and the
        # plaintext's buffer with the bytes of it written.
        self._chunk = 0
        self._opened = 0
        self._plaintext = None
        self._written = 0

    def _refused(self, why):
        self._pending = bytearray()
        self._plaintext = None
        return ObjectRefused(self._name, why)

    def _head_refusal(self, data, whole):
        """The first of the head's tests the object's first bytes `data`
        fail whatever bytes follow them, or, where `whole` (the read's every
        byte), as they stand; None where they fail none."""
        form = OBJECT_MAGIC + bytes([OBJECT_FORMAT])
        if bytes(data[:5]) != form[:len(data[:5])] or (whole and len(data) < 7):
            return "form"
        if len(data) < 7:
            return None
        if data[5] != self._direction:
            return "direction"
        n = data[6]
        name = self._name.encode("ascii")
        if (n == 0 or n != len(name) or bytes(data[7:7 + n]) != name[:len(data) - 7]
                or (whole and len(data) < 19 + n)):
            return "name"
        return None

    def _read_head(self):
        why = self._head_refusal(self._pending, whole=False)
        if why is not None:
            raise self._refused(why)
        if len(self._pending) < 7 or len(self._pending) < 19 + self._pending[6]:
            return
        n = self._pending[6]
        counter = int.from_bytes(self._pending[7 + n:15 + n], "big")
        if self._last_counter is not None and counter <= self._last_counter:
            raise self._refused("counter")
        self._ct_len = int.from_bytes(self._pending[15 + n:19 + n], "big")
        self._length = 19 + n + self._ct_len
        if (self._stated is not None and self._stated != self._length) or self._ct_len == 0:
            raise self._refused("lengths")
        self._counter = counter
        self._head = bytes(self._pending[:19 + n])
        del self._pending[:19 + n]

    def _plaintext_length(self):
        sealed = CHUNK_BYTES + suite2_hpke.NT
        chunks = -(-self._ct_len // sealed)
        return (chunks - 1) * CHUNK_BYTES + max(0, self._ct_len - (chunks - 1) * sealed - suite2_hpke.NT)

    def _open_chunks(self):
        """Opens every chunk whose bytes are all in hand, in its order."""
        while self._opened < self._ct_len:
            size = min(CHUNK_BYTES + suite2_hpke.NT, self._ct_len - self._opened)
            if len(self._pending) < size:
                return
            last = self._opened + size == self._ct_len
            if size < suite2_hpke.NT:
                raise self._refused("aead")
            try:
                chunk = self._aead.decrypt(self._counter.to_bytes(8, "big") + self._chunk.to_bytes(4, "big"),
                                           bytes(self._pending[:size]), self._head + bytes([1 if last else 0]))
            except InvalidTag:
                raise self._refused("aead") from None
            if not chunk and not (last and self._chunk == 0):
                raise self._refused("aead")
            if self._plaintext is None:
                self._plaintext = bytearray(self._plaintext_length())
            self._plaintext[self._written:self._written + len(chunk)] = chunk
            self._written += len(chunk)
            del self._pending[:size]
            self._opened += size
            self._chunk += 1

    def feed(self, piece):
        """Takes `piece`, the next bytes of the store's answer, and opens
        what they complete."""
        self._given += len(piece)
        self._pending += piece
        if self._head is None:
            self._read_head()
            if self._head is None:
                return
        self._open_chunks()
        if self._given > self._length:
            raise self._refused("lengths")

    def end(self):
        """(plaintext, counter) once the read gave every byte; raises
        ObjectRefused where the object is refused."""
        if self._head is None:
            raise self._refused(self._head_refusal(self._pending, whole=True) or "lengths")
        if self._given != self._length or self._opened != self._ct_len:
            raise self._refused("lengths")
        plaintext, self._plaintext = self._plaintext, None
        return plaintext, self._counter


def open_object(data: bytes, key: bytes, direction: int, name: str, last_counter=None):
    """(plaintext, counter) of the ECH2 object `data` read under `name` in
    `direction` with `key`, `last_counter` the counter last taken under that
    name (None for none): the tests of ObjectOpener over the object's bytes
    whole, its length the one stated. Raises ObjectRefused at the first test
    that fails."""
    opener = ObjectOpener(key, direction, name, last_counter, stated=len(data))
    opener.feed(bytes(data))
    plaintext, counter = opener.end()
    return bytes(plaintext), counter


class Directions:
    """One run's ECH2 objects at the securelock: the forward objects it reads
    under Kf, the counter last taken under each name kept, and the back
    objects it writes under Kb, numbered by its own counter from 0, which
    never returns to a value it used."""

    def __init__(self, kf: bytes, kb: bytes):
        self._kf = kf
        self._kb = kb
        self._taken = {}
        self._counter = 0

    def opener(self, name: str, stated=None) -> ObjectOpener:
        """The opener of the forward object read under `name` under Kf, the
        counter last taken under the name its floor, `stated` the length the
        store's answer states (None where it states none)."""
        return ObjectOpener(self._kf, FORWARD, name, self._taken.get(name), stated)

    def take(self, name: str, opened):
        """The plaintext of `opened`, an opener's end (plaintext, counter)
        of the forward object read under `name`, its counter taken under the
        name."""
        plaintext, counter = opened
        self._taken[name] = counter
        return plaintext

    def read(self, name: str, data: bytes) -> bytes:
        """The plaintext of the forward object `data` read under `name`, its
        bytes whole; raises ObjectRefused (ObjectOpener)."""
        opener = self.opener(name, len(data))
        opener.feed(bytes(data))
        return bytes(self.take(name, opener.end()))

    def write(self, name: str, plaintext: bytes) -> bytes:
        """The back object of `plaintext` under `name`, its counter the next
        of this run's."""
        sealed = seal_object(self._kb, BACK, name, self._counter, plaintext)
        self._counter += 1
        return sealed
