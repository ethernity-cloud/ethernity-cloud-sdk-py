"""The digests of a request's payload and input at the securelock
(securelock src task_digest.py) against pox-smart-contract-litvm
spec/proof-tags.json at SOURCE_COMMIT: the module's two labels in
labels.list; the request digest key of vectors.proofKey's challenge by
requestDigestKey.steps, made by the tests' own maker
(tests/request_digest.py), and the same key in the plaintext of
handover.json's vectors.task; vectors.digests payload, input and empty-input
made by the module and by the maker; a request's checksum held to a digest
in its one form."""
import hashlib
import hmac
import importlib
import json
import sys

import pytest

from tests import request_digest as maker
from tests.f_session_support import SRC
from tests.litvm_checkout import suite2_spec


def unhex(text):
    return bytes.fromhex(text.removeprefix("0x"))


@pytest.fixture
def task_digest(monkeypatch):
    monkeypatch.syspath_prepend(str(SRC))
    monkeypatch.delitem(sys.modules, "task_digest", raising=False)
    return importlib.import_module("task_digest")


@pytest.fixture
def tags():
    return suite2_spec("proof-tags.json")


def key_of(tags):
    return unhex(tags["vectors"]["requestDigestKey"]["key"])


def request_vectors(tags):
    """{name: (vector, role)} of the digests under the request digest key."""
    roles = {label: role for role, label in maker.LABELS.items()}
    return {vector["name"]: (vector, roles[vector["label"]]) for vector in tags["vectors"]["digests"]
            if vector["key"] == "requestDigestKey"}


def test_the_module_s_two_labels_are_the_file_s_and_begin_each_digest(task_digest, tags):
    listed = {entry["label"]: unhex(entry["bytesHex"]) for entry in tags["labels"]["list"]}
    assert list(task_digest.REQUEST_LABELS) == ["payload", "input"]
    for role, label in maker.LABELS.items():
        assert task_digest.REQUEST_LABELS[role] == listed[label] == label.encode("ascii") + b"\x00"
        alone = task_digest.request_digest(key_of(tags), role).digest()
        assert alone == hmac.new(key_of(tags), listed[label], hashlib.sha256).digest(), role
    with pytest.raises(ValueError, match="the payload or the input, not result"):
        task_digest.request_digest(key_of(tags), "result")


def test_the_maker_s_key_is_the_file_s_and_the_one_task_securelock_carries(tags):
    vector = tags["vectors"]["requestDigestKey"]
    assert len(tags["requestDigestKey"]["steps"]) == 2
    assert unhex(vector["salt"]) == bytes(32) and unhex(vector["info"]) == b"ecld-s2-request-digest-key\x00"
    prk, key = maker.request_digest_key(unhex(tags["vectors"]["proofKey"]["challengeBytesHex"]))
    same = prk == unhex(vector["prk"]) and key == key_of(tags)
    assert same, "the maker's PRK and key are the vector's"
    carried = json.loads(suite2_spec("handover.json")["vectors"]["task"]["plaintext"])["request_digest_key"]
    same = carried == key_of(tags).hex()
    assert same, "task.securelock's plaintext carries the key as 64 lower-case hex digits"


def test_the_file_s_digests_of_a_payload_an_input_and_an_empty_input_are_the_module_s_and_the_maker_s(
        task_digest, tags):
    vectors = request_vectors(tags)
    assert list(vectors) == ["payload", "input", "empty-input"]
    for name, (vector, role) in vectors.items():
        plaintext = vector["plaintext"].encode("utf-8")
        assert unhex(vector["message"]) == vector["label"].encode("ascii") + b"\x00" + plaintext, name
        for key in (key_of(tags), bytearray(key_of(tags))):
            digest = task_digest.request_digest(key, role)
            digest.update(plaintext)
            assert digest.digest().hex() == vector["digest"], name
        assert maker.request_digest(key_of(tags), role, vector["plaintext"]) == vector["digest"], name
    payload = vectors["payload"][0]
    data = payload["plaintext"].encode("utf-8")
    pieces = task_digest.request_digest(key_of(tags), "payload")
    pieces.update(data[:5])
    pieces.update(data[5:])
    assert len(data) > 5 and pieces.digest().hex() == payload["digest"], "the payload fed in two pieces"
    assert vectors["empty-input"][0]["plaintext"] == ""


def test_a_checksum_holds_where_its_64_lower_case_digits_give_the_digest(task_digest, tags):
    for name, (vector, _) in request_vectors(tags).items():
        text = vector["digest"]
        digest = bytes.fromhex(text)
        assert task_digest.checksum_holds(text, digest) is True, name
        changed = text[:10] + ("1" if text[10] == "0" else "0") + text[11:]
        assert text.upper() != text
        for other in (changed, text[1:], text + "0", text.upper(), "0x" + text, text + "\n", "", None, digest):
            assert task_digest.checksum_holds(other, digest) is False, name
        assert task_digest.checksum_holds(text, digest[:31]) is False, name
