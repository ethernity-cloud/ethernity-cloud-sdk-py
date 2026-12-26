"""The securelock's suite-2 primitives (securelock src suite2_kem.py,
suite2_hpke.py, suite2_handover.py) against pox-smart-contract-litvm
spec/handover.json and spec/key-set.json at SOURCE_COMMIT (read by
tests/litvm_checkout.suite2_spec): the key pairs of the vectors' seeds,
task.securelock opened with its PSK and psk_id and read as its seven
members, the last the request digest key of spec/proof-tags.json's vectors,
the plaintexts of other forms refused, the ready object sealed to the
trustedzone's key with Kf and Kb, the ECH2 objects of one run read and
written at their counters (forward the clock 0, the payload 1 and the input
2; back the mark 0, the result 1 and its code 2), the clock's form against
the file's marks, the forgery, the second start and the file's five
refusals.

The library the securelock runs (suite2_kem.KEM, pyca/cryptography) draws
its encapsulation's randomness itself, so the envelopes the vectors fix are
sealed again by the securelock's own code (suite2_handover.seal_envelope,
seal_ready) over a KEM of the test side that takes the vector's 80 bytes
(the ML-KEM part's 32 with tests/mlkem_reference.py, a copy of etny-pynithy
v3/build/trustedzone/test/mlkem_reference.py, then the P-384 scalar's 48);
every decapsulation and every key pair is the library's."""
import ast
import hashlib
import importlib
import inspect
import json
import sys
from pathlib import Path
from types import SimpleNamespace

import pytest
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from eth_utils import keccak

import tests.mlkem_reference as mlkem_reference
from tests.litvm_checkout import suite2_spec

SRC = Path(__file__).resolve().parents[1] / "ethernity_cloud_sdk_py/commands/pynithy/build/securelock/src"
MODULES = ("suite2_key_set", "suite2_kem", "suite2_hpke", "suite2_handover", "securelock_probe")
CHAIN_ID = 31337
POX = "0x5fc8d32690cc91d4c39d9d3abcbd16989f875707"
ORDER = 7


def unhex(text):
    return bytes.fromhex(text[2:] if text.startswith("0x") else text)


@pytest.fixture(scope="module")
def s():
    """The vectors (handover.json's `v`, key-set.json's images, the files
    whole) and the securelock's modules loaded anew."""
    handover = suite2_spec("handover.json")
    v = handover["vectors"]
    assert (v["chainId"], v["pox"], v["orderId"]) == (CHAIN_ID, POX, ORDER)
    sys.path.insert(0, str(SRC))
    try:
        for name in MODULES:
            sys.modules.pop(name, None)
        modules = {name: importlib.import_module(name) for name in MODULES}
    finally:
        sys.path.remove(str(SRC))
    return SimpleNamespace(handover=handover, v=v, images=suite2_spec("key-set.json")["vectors"]["images"],
                           envelope=suite2_spec("suite2-envelope.json"), kem=modules["suite2_kem"],
                           hpke=modules["suite2_hpke"], h=modules["suite2_handover"],
                           probe=modules["securelock_probe"])


def labelled(label, count):
    """The `count` bytes of keccak256 of "handover <label>", chained."""
    out = b""
    h = keccak(text=f"handover {label}")
    while len(out) < count:
        out += h
        h = keccak(h)
    return out[:count]


class GivenRandomness:
    """MLKEM1024-P384's encapsulation with the 80 bytes of `randomness`."""

    def __init__(self, kem_module, randomness):
        self.kem = kem_module
        self.randomness = randomness

    def encapsulate(self, public_key):
        k = self.kem
        recipient_point = bytes(public_key[k.MLKEM1024_KEY_BYTES:])
        pq_secret, pq_ciphertext = mlkem_reference.encaps(
            1024, bytes(public_key[:k.MLKEM1024_KEY_BYTES]), self.randomness[:32])
        ephemeral = ec.derive_private_key(int.from_bytes(self.randomness[32:80], "big"), ec.SECP384R1())
        sender_point = k._point(ephemeral)
        ecdh_x = ephemeral.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(
            ec.SECP384R1(), recipient_point))
        return pq_ciphertext + sender_point, k.shared_secret(pq_secret, ecdh_x, sender_point, recipient_point)


def keys(s, image):
    return s.kem.KEM.key_pair(unhex(s.images[image]["seed"]))


def psk_of(s):
    return unhex(s.v["task"]["psk"]), unhex(s.v["task"]["pskId"])


def request_key():
    """The request digest key of proof-tags.json's vectors, the one
    task.securelock of handover.json's carries."""
    return unhex(suite2_spec("proof-tags.json")["vectors"]["requestDigestKey"]["key"])


@pytest.mark.parametrize("image", ["securelock", "trustedzone", "anotherTrustedzone", "unsafeTrustedzone",
                                   "unsafeSecurelock"])
def test_the_key_pair_of_each_image_s_seed_is_the_file_s_public_key(s, image):
    _, public_key = keys(s, image)
    assert public_key == unhex(s.images[image]["publicKey"])
    assert len(public_key) == s.images[image]["publicKeyBytes"] == s.kem.PUBLIC_KEY_BYTES


def test_task_securelock_opens_at_the_securelock_with_its_psk_and_psk_id(s):
    h = s.h
    private_key, _ = keys(s, "securelock")
    envelope = unhex(s.v["task"]["envelope"])
    binding, psk, psk_id = h.open_task(envelope, ORDER, private_key, CHAIN_ID, POX)
    declared = json.loads(s.v["task"]["plaintext"])
    assert binding[:-1] == (ORDER, s.v["enclaveChallenge"], s.v["caller"], 3, 1)
    assert (binding.commits, binding.new_keys) == (declared["commits"], declared["new_keys"])
    key = binding.request_digest_key
    assert h.TaskBinding._fields[-1] == "request_digest_key" and type(key) is bytearray and len(key) == 32
    same = key == request_key()
    assert same, "the seventh member is the request digest key of proof-tags.json vectors.requestDigestKey"
    assert (psk, psk_id) == psk_of(s) and len(psk) == 48
    plaintext, _ = h.open_envelope(envelope, h.KIND_TASK, ORDER, private_key, CHAIN_ID, POX)
    assert plaintext.decode("utf-8") == s.v["task"]["plaintext"]
    assert h.seal_info(CHAIN_ID, POX, envelope[:31]) == unhex(s.v["task"]["info"])


def test_the_securelock_s_seal_of_kind_5_gives_the_file_s_task_envelope(s):
    h = s.h
    _, public_key = keys(s, "securelock")
    kem = GivenRandomness(s.kem, unhex(s.v["task"]["randomness"]))
    envelope, context = h.seal_envelope(public_key, h.KIND_TASK, s.v["keys"]["securelockKeyVersion"], ORDER,
                                        s.v["task"]["plaintext"].encode("utf-8"), CHAIN_ID, POX, kem=kem)
    assert envelope == unhex(s.v["task"]["envelope"])
    assert s.hpke.export(context, h.PSK_LABEL, 48) == unhex(s.v["task"]["psk"])
    assert kem.encapsulate(public_key)[1] == unhex(s.v["task"]["sharedSecret"])


def ready_of(s, randomness_label, psk, psk_id):
    _, tz_public = keys(s, "trustedzone")
    return s.h.seal_ready(tz_public, s.v["keys"]["trustedzoneKeyVersion"], ORDER,
                          s.v["ready"]["plaintext"].encode("utf-8"), psk, psk_id, CHAIN_ID, POX,
                          kem=GivenRandomness(s.kem, labelled(randomness_label, 80)))


def test_the_ready_object_is_the_file_s_envelope_with_its_kf_and_kb(s):
    assert labelled("ready randomness", 80) == unhex(s.v["ready"]["randomness"])
    key = unhex(json.loads(s.v["ready"]["plaintext"])["key"])
    assert s.probe.ready_plaintext(ORDER, key) == s.v["ready"]["plaintext"]
    envelope, kf, kb = ready_of(s, "ready randomness", *psk_of(s))
    assert envelope == unhex(s.v["ready"]["envelope"])
    assert kf == unhex(s.v["ready"]["kf"]) and kb == unhex(s.v["ready"]["kb"])
    assert s.h.seal_info(CHAIN_ID, POX, envelope[:31]) == unhex(s.v["ready"]["info"])
    assert envelope[11] == 0x01 and envelope[12] == 0x06


def test_the_trustedzone_opens_the_ready_object_under_the_psk_with_the_same_keys(s):
    h = s.h
    tz_private, _ = keys(s, "trustedzone")
    plaintext, context = h.open_envelope(unhex(s.v["ready"]["envelope"]), h.KIND_READY, ORDER, tz_private,
                                         CHAIN_ID, POX, *psk_of(s))
    assert plaintext.decode("utf-8") == s.v["ready"]["plaintext"]
    assert context.key == unhex(s.v["ready"]["key"]) and context.base_nonce == unhex(s.v["ready"]["baseNonce"])
    assert s.hpke.export(context, h.FORWARD_LABEL, 32) == unhex(s.v["ready"]["kf"])
    assert s.hpke.export(context, h.BACK_LABEL, 32) == unhex(s.v["ready"]["kb"])
    assert s.kem.KEM.decapsulate(tz_private, unhex(s.v["ready"]["envelope"])[31:31 + 1665]) == unhex(
        s.v["ready"]["sharedSecret"])


def test_the_envelopes_refusals_at_each_enclave(s):
    h = s.h
    sl_private, _ = keys(s, "securelock")
    tz_private, _ = keys(s, "trustedzone")
    task, ready = unhex(s.v["task"]["envelope"]), unhex(s.v["ready"]["envelope"])
    _, *forged_psk = h.open_task(unhex(s.v["forgery"]["forgedTask"]), ORDER, sl_private, CHAIN_ID, POX)
    given = {case["name"]: case for case in s.v["refusals"]}
    opened = lambda name: h.open_task(unhex(given[name]["envelope"]), ORDER, sl_private, CHAIN_ID, POX)
    cases = {
        "task-for-order-8": lambda: h.open_task(task, ORDER + 1, sl_private, CHAIN_ID, POX),
        "ready-of-another-run": lambda: h.open_envelope(ready, h.KIND_READY, ORDER, tz_private, CHAIN_ID, POX,
                                                        *forged_psk),
        "task-as-ready": lambda: h.open_envelope(task, h.KIND_READY, ORDER, tz_private, CHAIN_ID, POX, *psk_of(s)),
        "task-of-six-members": lambda: opened("task-of-six-members"),
        "task-key-upper-case": lambda: opened("task-key-upper-case"),
    }
    assert sorted(cases) == sorted(given)
    for name, case in given.items():
        if case["expected"] == "plaintext":
            plaintext, _ = h.open_envelope(unhex(case["envelope"]), h.KIND_TASK, ORDER, sl_private, CHAIN_ID, POX)
            same = plaintext == case["plaintext"].encode("utf-8")
            assert same, f"{name}: the envelope opens"
            with pytest.raises(h.TaskRefused):
                cases[name]()
            continue
        with pytest.raises(h.EnvelopeRefused) as refused:
            cases[name]()
        assert refused.value.why == case["expected"], name


def object_plaintext(case):
    if case["plaintext"] is None:
        return None
    if "text" in case["plaintext"]:
        return case["plaintext"]["text"].encode("utf-8")
    label = case["plaintext"]["rule"].split('"handover ')[1].split('"')[0]
    return labelled(label, case["plaintext"]["bytes"])


def cases_of(s):
    return {c["name"]: c for c in s.v["objects"]}


def test_the_securelock_writes_the_back_objects_of_the_file_with_its_counters(s):
    directions = s.h.Directions(unhex(s.v["ready"]["kf"]), unhex(s.v["ready"]["kb"]))
    cases = cases_of(s)
    for name, store_name in (("started", "run.started.securelock"), ("result", "result.txt.securelock"),
                             ("result-code", "result_code.txt.securelock")):
        sealed = directions.write(store_name, object_plaintext(cases[name]))
        assert sealed == unhex(cases[name]["hex"]) and len(sealed) == cases[name]["objectBytes"], name


def test_the_forward_objects_the_trustedzone_seals_are_the_file_s(s):
    kf = unhex(s.v["ready"]["kf"])
    cases = cases_of(s)
    for name, store_name, counter in (("clock", "task.clock.securelock", 0), ("payload", "payload.etny.securelock", 1),
                                      ("input", "input.txt.securelock", 2),
                                      ("payload-one-full-chunk", "payload.etny.securelock", 1)):
        sealed = s.h.seal_object(kf, s.h.FORWARD, store_name, counter, object_plaintext(cases[name]))
        assert len(sealed) == cases[name]["objectBytes"], name
        if "hex" in cases[name]:
            assert sealed == unhex(cases[name]["hex"]), name
        else:
            assert hashlib.sha256(sealed).digest() == unhex(cases[name]["sha256"]), name


def object_bytes(s, case):
    """The object's bytes: given, or sealed again from the generator's labels
    at the payload's counter, 1, and held to the file's SHA-256."""
    if "hex" in case:
        return unhex(case["hex"])
    h = s.h
    kf = unhex(s.v["ready"]["kf"])
    if case["name"] == "payload-last-flag-first":
        plaintext = labelled("payload", 1052672)
        chunks = [plaintext[:h.CHUNK_BYTES], plaintext[h.CHUNK_BYTES:]]
        head = h._object_head(h.FORWARD, "payload.etny.securelock", 1, len(plaintext) + 32)
        sealed = head + b"".join(AESGCM(kf).encrypt((1).to_bytes(8, "big") + i.to_bytes(4, "big"), c, head + b"\x01")
                                 for i, c in enumerate(chunks))
    else:
        sealed = h.seal_object(kf, h.FORWARD, "payload.etny.securelock", 1, object_plaintext(case))
    assert hashlib.sha256(sealed).digest() == unhex(case["sha256"])
    return sealed


# How each object of the file is read: the name it is read under, the
# counter last taken under that name, the key and the direction.
READS = {
    "clock": ("task.clock.securelock", None, "kf", "FORWARD"),
    "payload": ("payload.etny.securelock", None, "kf", "FORWARD"),
    "input": ("input.txt.securelock", None, "kf", "FORWARD"),
    "payload-one-full-chunk": ("payload.etny.securelock", None, "kf", "FORWARD"),
    "started": ("run.started.securelock", None, "kb", "BACK"),
    "result": ("result.txt.securelock", None, "kb", "BACK"),
    "result-code": ("result_code.txt.securelock", None, "kb", "BACK"),
    "input-under-another-name": ("payload.etny.securelock", None, "kf", "FORWARD"),
    "input-counter-not-above": ("input.txt.securelock", 2, "kf", "FORWARD"),
    "payload-last-flag-first": ("payload.etny.securelock", None, "kf", "FORWARD"),
    "input-chunk-bit": ("input.txt.securelock", None, "kf", "FORWARD"),
    "result-as-forward": ("result.txt.securelock", None, "kb", "FORWARD"),
    "input-under-kb": ("input.txt.securelock", None, "kb", "FORWARD"),
}


def test_every_object_of_the_file_is_read(s):
    assert sorted(READS) == sorted(cases_of(s))


@pytest.mark.parametrize("name", sorted(READS))
def test_each_ech2_object_of_the_file_reads_as_it_states(s, name):
    h = s.h
    case = cases_of(s)[name]
    store_name, last, key, direction = READS[name]
    data = object_bytes(s, case)
    read = lambda: h.open_object(data, unhex(s.v["ready"][key]), getattr(h, direction), store_name, last)
    if case["expected"]["opens"]:
        plaintext, counter = read()
        assert str(counter) == case["expected"]["counter"]
        assert hashlib.sha256(plaintext).digest() == unhex(case["expected"]["plaintextSha256"])
    else:
        with pytest.raises(h.ObjectRefused) as refused:
            read()
        assert refused.value.why == case["expected"]["why"]


def test_the_clock_s_form_reads_the_file_s_marks_as_the_trustedzone_s_plaintext_test_reads_them(s):
    """started.reading's plaintext test is clock.plaintext's form with the
    order's id, the test the securelock holds its clock to (clock_block):
    it takes the clock and the plaintext of the mark and of the mark of
    another anchor, and refuses each mark the file refuses on its
    plaintext."""
    h = s.h
    kb = unhex(s.v["ready"]["kb"])
    assert labelled("clock", 32).hex() == s.v["clock"]["hash"]
    assert h.clock_block(s.v["clock"]["plaintext"].encode("utf-8"), ORDER) == s.v["clock"]["block"]
    assert [m["name"] for m in s.v["marks"]["vectors"] if m["expected"]["taken"]] == ["mark"]
    for mark in s.v["marks"]["vectors"]:
        why = mark["expected"].get("why")
        read = lambda: h.open_object(unhex(mark["hex"]), kb, h.BACK, mark["readUnder"])
        if why in ("aead", "name"):
            with pytest.raises(h.ObjectRefused) as refused:
                read()
            assert refused.value.why == why, mark["name"]
            continue
        plaintext, _ = read()
        if why == "plaintext":
            with pytest.raises(h.ClockRefused):
                h.clock_block(plaintext, ORDER)
        else:
            assert (h.clock_block(plaintext, ORDER) == s.v["clock"]["block"]) is (why is None), mark["name"]


def test_a_forward_object_is_taken_once_under_its_name(s):
    h = s.h
    directions = h.Directions(unhex(s.v["ready"]["kf"]), unhex(s.v["ready"]["kb"]))
    data = unhex(cases_of(s)["input"]["hex"])
    assert directions.read("input.txt.securelock", data) == b'{"input":"session-free task input"}'
    with pytest.raises(h.ObjectRefused) as refused:
        directions.read("input.txt.securelock", data)
    assert refused.value.why == "counter"


def test_an_object_of_no_chunk_and_a_chunk_shorter_than_its_tag_are_refused(s):
    h = s.h
    kf = unhex(s.v["ready"]["kf"])
    head = h._object_head(h.FORWARD, "input.txt.securelock", 0, 0)
    with pytest.raises(h.ObjectRefused) as refused:
        h.open_object(head, kf, h.FORWARD, "input.txt.securelock")
    assert refused.value.why == "lengths"
    short = h._object_head(h.FORWARD, "input.txt.securelock", 0, 15) + bytes(15)
    with pytest.raises(h.ObjectRefused) as refused:
        h.open_object(short, kf, h.FORWARD, "input.txt.securelock")
    assert refused.value.why == "aead"
    empty = h.seal_object(kf, h.FORWARD, "input.txt.securelock", 0, b"")
    assert len(empty) == 19 + len("input.txt.securelock") + 16
    assert h.open_object(empty, kf, h.FORWARD, "input.txt.securelock") == (b"", 0)


def test_a_party_without_the_trustedzone_s_key_gets_nothing_run(s):
    h = s.h
    f = s.v["forgery"]
    sl_private, _ = keys(s, "securelock")
    forged = unhex(f["forgedTask"])
    _, psk, psk_id = h.open_task(forged, ORDER, sl_private, CHAIN_ID, POX)
    assert f["securelockOpensTask"] is True
    envelope, kf, _ = ready_of(s, "ready to forged randomness", psk, psk_id)
    assert envelope == unhex(f["readyToForged"]) and kf == unhex(f["securelockKf"])
    _, context = h.open_envelope(forged, h.KIND_TASK, ORDER, sl_private, CHAIN_ID, POX)
    assert s.hpke.export(context, h.FORWARD_LABEL, 32) == unhex(f["partyKey"])
    with pytest.raises(h.ObjectRefused) as refused:
        h.Directions(kf, b"\0" * 32).read("payload.etny.securelock", unhex(f["partyPayload"]))
    assert refused.value.why == f["expected"]


def test_a_second_start_makes_another_ready_object_and_other_keys(s):
    h = s.h
    second = s.v["secondStart"]
    envelope, kf, kb = ready_of(s, "second ready randomness", *psk_of(s))
    assert envelope == unhex(second["ready"]) and kf == unhex(second["kf"]) and kb == unhex(second["kb"])
    assert (kf != unhex(s.v["ready"]["kf"]) and kb != unhex(s.v["ready"]["kb"])) is second["differ"]
    back = h.Directions(kf, kb).write("result.txt.securelock", b"Hello, World!")
    assert back == unhex(second["backObject"])
    with pytest.raises(h.ObjectRefused) as refused:
        h.open_object(back, unhex(s.v["ready"]["kb"]), h.BACK, "result.txt.securelock")
    assert refused.value.why == second["expected"]


def test_the_library_s_encapsulation_opens_under_the_recipient_s_seed(s):
    tz_private, tz_public = keys(s, "trustedzone")
    enc, secret = s.kem.KEM.encapsulate(tz_public)
    assert len(enc) == 1665 and s.kem.KEM.decapsulate(tz_private, enc) == secret
    _, psk, psk_id = s.h.open_task(unhex(s.v["task"]["envelope"]), ORDER, keys(s, "securelock")[0], CHAIN_ID, POX)
    envelope, kf, kb = s.h.seal_ready(tz_public, 1, ORDER, b"{}", psk, psk_id, CHAIN_ID, POX)
    plaintext, context = s.h.open_envelope(envelope, s.h.KIND_READY, ORDER, tz_private, CHAIN_ID, POX, psk, psk_id)
    assert plaintext == b"{}" and s.hpke.export(context, s.h.FORWARD_LABEL, 32) == kf


def test_the_securelock_image_pins_the_library_the_python_trustedzone_pins():
    # The freeze stage installs the securelock's own packages from requirements.txt.
    listing = (SRC.parent / "requirements.txt").read_text(encoding="utf-8")
    pins = [word for word in listing.replace("\\", " ").split() if word.startswith("cryptography")]
    assert pins == ["cryptography==50.0.2"]


def test_the_opener_s_and_the_reading_s_tests_are_the_file_s_in_their_order(s):
    whys = [t["why"] for t in s.envelope["opener"]["tests"]]
    assert list(s.h.OPENER_TESTS) == [w for w in whys if w != "utf8"]
    assert list(s.h.OBJECT_TESTS) == [r.split(":")[0] for r in s.handover["objects"]["reading"]]
    assert [(k["kind"], k["mode"]) for k in s.envelope["kinds"]] == sorted(s.h.MODE_OF_KIND.items())


MUTATIONS = {
    "short": (lambda e: e[:30], "form"),
    "magic": (lambda e: b"ECE3" + e[4:], "form"),
    "kem": (lambda e: e[:5] + b"\x00\x50" + e[7:], "suite"),
    "mode": (lambda e: e[:11] + b"\x01" + e[12:], "suite"),
    "lengths": (lambda e: e + b"\x00", "lengths"),
    "point": (lambda e: e[:31 + 1664] + bytes([e[31 + 1664] ^ 1]) + e[31 + 1665:], "point"),
    "aead": (lambda e: e[:-1] + bytes([e[-1] ^ 1]), "aead"),
}


@pytest.mark.parametrize("mutation", sorted(MUTATIONS))
def test_task_securelock_is_refused_at_the_first_test_it_fails(s, mutation):
    mutate, why = MUTATIONS[mutation]
    sl_private, _ = keys(s, "securelock")
    with pytest.raises(s.h.EnvelopeRefused) as refused:
        s.h.open_task(mutate(unhex(s.v["task"]["envelope"])), ORDER, sl_private, CHAIN_ID, POX)
    assert refused.value.why == why


# The digits of a request digest key of these tests' own, and the last member
# of a plaintext that carries them.
DIGITS = "0123456789abcdef" * 4
KEY_MEMBER = f',"request_digest_key":"{DIGITS}"'


def _task(text="", key=KEY_MEMBER, **members):
    """A task plaintext of the vectors' members, `members` in the place of
    theirs, with `text` after new_keys where given and `key` as the last
    member."""
    task = dict(order_id=7, challenge="c", caller="0x37df13749926d9d069beeb2c58bee59f3683c10f", handover=3,
                commits=3, new_keys=1)
    task.update(members)
    return json.dumps(task, separators=(",", ":"))[:-1] + text + key + "}"


NOT_JSON = "task.securelock is not JSON of UTF-8 text"
NOT_THE_SEVEN = ("task.securelock does not hold order_id, challenge, caller, handover, commits, new_keys and "
                 "request_digest_key in this order")
NOT_COMPACT = "task.securelock is not compact JSON"
NOT_A_KEY = ("task.securelock does not end with its last member, request_digest_key of 64 lower-case hex digits, "
             "with no white space")
NO_MEMBER_BEFORE = "task.securelock is of 89 bytes or fewer: no member stands before request_digest_key"

# The plaintexts read_task refuses, each with the refusal's text.
TASKS = {
    "handover-2": (_task(handover=2), "task.securelock is not of hand-over 3"),
    "other-order": (_task(order_id=8), "task.securelock is not of order 7"),
    "order-of-members": ('{"challenge":"c","order_id":7,"caller":"0x37df13749926d9d069beeb2c58bee59f3683c10f",'
                         '"handover":3,"commits":3,"new_keys":1' + KEY_MEMBER + "}", NOT_THE_SEVEN),
    "no-challenge": (_task(challenge=""), "task.securelock holds no enclave challenge"),
    "caller-upper-case": (_task(caller="0x37DF13749926d9d069beeb2c58bee59f3683c10f"),
                          "task.securelock's caller is not 0x and 40 lower-case hex digits"),
    "white-space": (_task().replace('"challenge":', ' "challenge":'), NOT_COMPACT),
    "order-id-text": (_task(order_id="7"), "task.securelock is not of order 7"),
    "a-member-before-the-key": (_task(',"x":1'), NOT_THE_SEVEN),
    "the-four-members-of-hand-over-2": (
        '{"order_id":7,"challenge":"c","caller":"0x37df13749926d9d069beeb2c58bee59f3683c10f","handover":3'
        + KEY_MEMBER + "}", NOT_THE_SEVEN),
    "no-new-keys": ('{"order_id":7,"challenge":"c","caller":"0x37df13749926d9d069beeb2c58bee59f3683c10f",'
                    '"handover":3,"commits":3' + KEY_MEMBER + "}", NOT_THE_SEVEN),
    "commits-257": (_task(commits=257), "task.securelock's commits is not a whole number of 0 to 256"),
    "new-keys-257": (_task(new_keys=257), "task.securelock's new_keys is not a whole number of 0 to 256"),
    "commits-below-0": (_task(commits=-1), "task.securelock's commits is not a whole number of 0 to 256"),
    "commits-text": (_task(commits="3"), "task.securelock's commits is not a whole number of 0 to 256"),
    "new-keys-true": (_task(new_keys=True), "task.securelock's new_keys is not a whole number of 0 to 256"),
    "commits-3.0": (_task().replace('"commits":3', '"commits":3.0'),
                    "task.securelock's commits is not a whole number of 0 to 256"),
    "commits-in-exponent-form": (_task().replace('"commits":3', '"commits":3e0'), NOT_COMPACT),
    "not-utf8": (b'{"order_id":7,"challenge":"\xff"' + KEY_MEMBER.encode("ascii") + b"}", NOT_JSON),
    "no-json-before-the-key": ("order 7" + KEY_MEMBER + "}", NOT_JSON),
    "the-key-in-an-array": ("[7" + KEY_MEMBER + "}", NOT_JSON),
    "the-six-members": (_task(key=""), NOT_A_KEY),
    "a-key-of-upper-case-digits": (_task().replace(DIGITS, DIGITS.upper()), NOT_A_KEY),
    "a-key-of-63-digits": (_task().replace(DIGITS, DIGITS[1:]), NOT_A_KEY),
    "a-key-of-65-digits": (_task().replace(DIGITS, DIGITS + "0"), NOT_A_KEY),
    "a-first-digit-outside-hex": (_task().replace(DIGITS, "g" + DIGITS[1:]), NOT_A_KEY),
    "a-last-digit-outside-hex": (_task().replace(DIGITS, DIGITS[:-1] + "g"), NOT_A_KEY),
    "0x-before-the-key": (_task().replace(DIGITS, "0x" + DIGITS), NOT_A_KEY),
    "0x-in-the-place-of-two-digits": (_task().replace(DIGITS, "0x" + DIGITS[2:]), NOT_A_KEY),
    "a-key-that-is-no-text": (_task().replace(f'"{DIGITS}"', DIGITS), NOT_A_KEY),
    "a-member-after-the-key": (_task(key=KEY_MEMBER + ',"x":1'), NOT_A_KEY),
    "the-key-before-new-keys": (_task(text=KEY_MEMBER + ',"new_keys":1', key="").replace(',"new_keys":1', "", 1),
                                NOT_A_KEY),
    "white-space-before-the-key-s-name": (_task().replace(',"request_digest_key"', ', "request_digest_key"'),
                                          NOT_A_KEY),
    "white-space-before-the-key-s-digits": (_task().replace('"request_digest_key":', '"request_digest_key": '),
                                            NOT_A_KEY),
    "a-line-end-after-it": (_task() + "\n", NOT_A_KEY),
    "nothing": (b"", NO_MEMBER_BEFORE),
    "the-key-s-member-alone": (KEY_MEMBER + "}", NO_MEMBER_BEFORE),
    "88-bytes": ((KEY_MEMBER + "}")[1:], NO_MEMBER_BEFORE),
}


def test_the_declared_counts_at_their_bounds_are_taken(s):
    for commits, new_keys in ((0, 0), (256, 256), (0, 256)):
        binding = s.h.read_task(_task(commits=commits, new_keys=new_keys).encode("utf-8"), 7)
        assert (binding.commits, binding.new_keys) == (commits, new_keys)
        assert binding.request_digest_key == bytes.fromhex(DIGITS)


@pytest.mark.parametrize("name", sorted(TASKS))
def test_a_task_plaintext_outside_its_form_is_refused(s, name):
    text, refusal = TASKS[name]
    with pytest.raises(s.h.TaskRefused) as refused:
        s.h.read_task(text if isinstance(text, bytes) else text.encode("utf-8"), 7)
    assert str(refused.value) == refusal
    assert refused.value.__cause__ is None and refused.value.__context__ is None, "it chains no other error"
    assert s.h.read_task(s.v["task"]["plaintext"].encode("utf-8"), 7).caller == s.v["caller"]


@pytest.mark.parametrize("name", ["other-order", "not-utf8", "a-member-before-the-key", "a-last-digit-outside-hex"])
def test_the_key_a_refused_plaintext_gave_holds_zeros(s, monkeypatch, name):
    text, _ = TASKS[name]
    made = []

    def recorded(size):
        made.append(bytearray(size))
        return made[-1]
    monkeypatch.setattr(s.h, "bytearray", recorded, raising=False)
    with pytest.raises(s.h.TaskRefused):
        s.h.read_task(text if isinstance(text, bytes) else text.encode("utf-8"), 7)
    assert [len(key) for key in made] == [32] and not any(made[0])
    s.h.read_task(_task().encode("utf-8"), 7)
    assert len(made) == 2 and made[1] == bytes.fromhex(DIGITS)


def test_the_plaintext_is_released_before_the_answer_whether_it_is_read_or_refused(s):
    for text in (_task(), TASKS["other-order"][0], TASKS["a-key-of-upper-case-digits"][0]):
        plaintext = bytearray(text.encode("utf-8"))
        try:
            s.h.read_task(plaintext, 7)
        except s.h.TaskRefused:
            pass
        # A bytearray that a view still exports takes no change of length.
        plaintext.clear()
        assert len(plaintext) == 0


def test_the_key_s_digits_are_read_as_bytes_with_no_text_and_no_number_of_them(s):
    def body(function):
        """The function's statements after its docstring."""
        return "\n".join(ast.unparse(node) for node in ast.parse(inspect.getsource(function)).body[0].body[1:])
    assert (s.h.KEY_MEMBER_BYTES, len(s.h.KEY_MEMBER_HEAD), len(s.h.KEY_MEMBER_TAIL)) == (89, 23, 2)
    reader = body(s.h._request_digest_key_of)
    for made in ("decode", "fromhex", "int(", "json.loads", "re.", "hex(", "bytes(", "str(", "tobytes", "join"):
        assert made not in reader, made
    assert "_request_digest_key_of(member)" in body(s.h.read_task)
    assert "with memoryview(plaintext) as view, view[before:] as member:" in body(s.h.read_task)


def test_the_trustedzones_task_plaintext_is_the_file_s_form(s):
    assert list(json.loads(s.v["task"]["plaintext"])) == s.h.TASK_KEYS
    assert s.h.TASK_KEYS[-1] == "request_digest_key" and len(s.h.TASK_KEYS) == 7
    assert s.h.DECLARED_MAX == 256 and "0 to 256" in s.handover["task"]["rule"]
    assert '"request_digest_key":"<64 lower-case hex>"}' in s.handover["task"]["rule"]


CONFIG = b'{"order_id":7,"close_after_seconds":3300,"max_messages":256}'
# The configs session_config refuses, each as the plaintext's bytes.
CONFIGS = {
    "a fourth member": b'{"order_id":7,"close_after_seconds":3300,"input_cutoff_seconds":3000,"max_messages":256}',
    "the reserved member": b'{"order_id":7,"close_after_seconds":3300,"max_messages":256,"reserved":true}',
    "white space after a colon": CONFIG.replace(b'"max_messages":', b'"max_messages": '),
    "white space after a comma": CONFIG.replace(b',"max_messages"', b', "max_messages"'),
    "another order's": CONFIG.replace(b":7,", b":8,"),
    "the members in another order": b'{"close_after_seconds":3300,"order_id":7,"max_messages":256}',
    "seconds of a fraction": CONFIG.replace(b"3300", b"3300.5"),
    "a number of a leading zero": CONFIG.replace(b"256", b"0256"),
    "a number as a string": CONFIG.replace(b"256", b'"256"'),
    "a number below 0": CONFIG.replace(b"3300", b"-1"),
    "a number above 2^53 - 1": CONFIG.replace(b"3300", b"9007199254740992"),
    "a line end after it": CONFIG + b"\n",
    "no JSON": b"close",
}


def test_a_config_of_the_file_s_form_is_taken(s):
    assert s.h.session_config(CONFIG, 7) == s.h.SessionConfig(3300, 256)
    assert s.h.session_config(CONFIG.replace(b"3300", b"0"), 7).close_after_seconds == 0
    assert s.h.session_config(CONFIG.replace(b"3300", b"9007199254740991"), 7).close_after_seconds == 2 ** 53 - 1
    assert '{"order_id":<n>,"close_after_seconds":<s>,"max_messages":<n>}' in s.handover["objects"]["plaintexts"][
        "config"]


@pytest.mark.parametrize("name", sorted(CONFIGS))
def test_a_config_outside_its_form_is_refused(s, name):
    with pytest.raises(s.h.ConfigRefused):
        s.h.session_config(CONFIGS[name], 7)


def test_the_store_names_are_the_python_stack_s_of_the_file(s):
    names, pynithy = s.h.NAMES, s.handover["objects"]["names"]["pynithy"]
    forward = [names.payload, names.input, names.session_config, names.session_input.format("<n>"),
               names.session_control, names.clock]
    back = [names.session_ready, names.session_output.format("<n>"), names.result, names.result_code, names.started]
    assert (forward, back) == (pynithy["forward"], pynithy["back"])
    assert names.ready == pynithy["ready"] == s.handover["ready"]["names"]["pynithy"]
    assert names.task == s.handover["task"]["name"]
