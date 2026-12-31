"""A forward ECH2 object opened as the store's one answer comes, in its
pieces (suite2_handover.ObjectOpener, the template's forward_bytes,
swift_stream_service read_object): the hand-over's vectors give the same
bytes and the same refusals in pieces of every size, each refusal at the same
chunk; the opener holds, beside the plaintext's buffer, no more sealed bytes
than one chunk's and one piece; the buffer is made once the first chunk
opened; the object's length is held to the length the store states before a
chunk is opened and to the bytes the read gives; a read that ends partway is
made again and takes the counter once. The vectors are pox-smart-contract-
litvm spec handover.json's."""
import importlib
import sys
from types import SimpleNamespace

import pytest

from tests.f_session_support import PIECE_BYTES, SRC, load_modules
from tests.securelock_main import PAYLOAD, run_main
from tests.test_suite2_handover_vectors import READS, cases_of, object_bytes, s, unhex  # noqa: F401 (s: fixture)

KF = bytes(range(32))
NAME = "payload.securelock"
SIZES = (1, 7, 4096, PIECE_BYTES)


@pytest.fixture
def h(monkeypatch):
    return load_modules(monkeypatch)["suite2_handover"]


def _outcome(h, opener, pieces):
    """("opens", plaintext, counter) of the opener over `pieces`, or
    ("refused", why, the number of the chunk the refusal was met at)."""
    try:
        for piece in pieces:
            opener.feed(piece)
        plaintext, counter = opener.end()
        return "opens", bytes(plaintext), counter
    except h.ObjectRefused as refused:
        return "refused", refused.why, opener._chunk


def _pieces(data, size):
    return [data[at:at + size] for at in range(0, len(data), size)]


@pytest.mark.parametrize("name", sorted(READS))
def test_each_object_of_the_file_opens_in_pieces_as_it_opens_whole_each_refusal_at_the_same_chunk(s, name):
    h = s.h
    store_name, last, key, direction = READS[name]
    data = object_bytes(s, cases_of(s)[name])
    opener = lambda stated: h.ObjectOpener(unhex(s.v["ready"][key]), getattr(h, direction), store_name, last, stated)
    whole = _outcome(h, opener(len(data)), [data])
    for size in SIZES:
        for stated in (len(data), None):
            assert _outcome(h, opener(stated), _pieces(data, size)) == whole, (size, stated)


def _held_sealed(opener):
    """The bytes of the object the opener holds beside its plaintext's
    buffer."""
    return sum(len(value) for key, value in vars(opener).items()
               if isinstance(value, (bytes, bytearray)) and key != "_plaintext")


def test_an_object_of_several_chunks_is_opened_holding_no_more_sealed_bytes_than_a_chunk_and_a_piece(h):
    plaintext = bytes(range(256)) * (3 * h.CHUNK_BYTES // 256) + b"tail" * 250
    data = h.seal_object(KF, h.FORWARD, NAME, 0, plaintext)
    opener = h.ObjectOpener(KF, h.FORWARD, NAME, None, len(data))
    held = []
    for piece in _pieces(data, PIECE_BYTES):
        opener.feed(piece)
        held.append(_held_sealed(opener))
    assert max(held) <= h.CHUNK_BYTES + 16 + PIECE_BYTES and len(held) == 4
    opened, counter = opener.end()
    assert type(opened) is bytearray and bytes(opened) == plaintext and counter == 0


def test_an_object_whose_first_chunk_does_not_open_makes_no_buffer_whatever_length_its_head_states(h):
    data = bytearray(h.seal_object(KF, h.FORWARD, NAME, 0, b"x" * (2 * h.CHUNK_BYTES)))
    n = len(NAME)
    for ct_len in (2 * (h.CHUNK_BYTES + 16), 0xFFFFFFFF):
        stated = bytearray(data)
        stated[15 + n:19 + n] = ct_len.to_bytes(4, "big")
        stated[19 + n] ^= 1
        opener = h.ObjectOpener(KF, h.FORWARD, NAME)
        assert _outcome(h, opener, _pieces(bytes(stated[:19 + n + h.CHUNK_BYTES + 16]), 4096)) == ("refused", "aead", 0)
        assert opener._plaintext is None


def test_the_length_is_held_to_the_stated_size_before_a_chunk_and_to_the_bytes_the_read_gives(h):
    data = h.seal_object(KF, h.FORWARD, NAME, 0, b"y" * 70000)
    damaged = bytearray(data)
    damaged[-1] ^= 1
    for given, stated in ((data, len(data) + 1), (data, len(data) - 1), (bytes(damaged), len(data) + 1)):
        opener = h.ObjectOpener(KF, h.FORWARD, NAME, None, stated)
        assert _outcome(h, opener, _pieces(given, 4096)) == ("refused", "lengths", 0)
        assert opener._plaintext is None
    for given in (data[:-1], data + b"\0"):
        for stated in (len(data), None):
            opener = h.ObjectOpener(KF, h.FORWARD, NAME, None, stated)
            assert _outcome(h, opener, _pieces(given, 4096))[:2] == ("refused", "lengths"), (len(given), stated)
            assert opener._plaintext is None


def test_a_read_that_ends_partway_is_made_again_gives_the_same_bytes_and_takes_the_counter_once(
        monkeypatch, capsys, tmp_path):
    run = run_main(monkeypatch, capsys, tmp_path, "ecld.result(ecld.input)", "the input",
                   broken_reads={PAYLOAD: 1, "input.securelock": 1})
    assert run.store.broken == [PAYLOAD, "input.securelock"]
    assert run.store.gets.count(PAYLOAD) == 2 and run.store.gets.count("input.securelock") == 2
    assert run.code == "0" and '"data": "the input"' in run.result


class _Response:
    """The store's answer of an object as minio's get_object gives it: the
    headers with the object's ETag, stream(amt) in reads of at most `amt`
    bytes, close and release_conn."""

    def __init__(self, data, length):
        self.headers = dict({} if length is None else {"Content-Length": length}, ETag='"e7a9"')
        self.data = data
        self.amounts = []
        self.ends = []

    def stream(self, amt):
        self.amounts.append(amt)
        return (self.data[at:at + amt] for at in range(0, len(self.data), amt))

    def close(self):
        self.ends.append("close")

    def release_conn(self):
        self.ends.append("release")


@pytest.mark.parametrize("length, stated", [("2621440", 2621440), (None, None), ("2621440 ", None), ("٢", None)],
                         ids=["stated", "none", "not digits alone", "not ascii digits"])
def test_the_store_s_client_hands_its_answer_on_in_reads_of_at_most_a_mib_with_the_length_it_states(
        monkeypatch, length, stated):
    monkeypatch.syspath_prepend(str(SRC))
    monkeypatch.delitem(sys.modules, "swift_stream_service", raising=False)
    store_module = importlib.import_module("swift_stream_service")
    data = bytes(2621440)
    response = _Response(data, length)
    store = store_module.SwiftStreamService.__new__(store_module.SwiftStreamService)
    store.client = SimpleNamespace(get_object=lambda bucket, name: response)
    seen = []
    status, answer = store.read_object("b", NAME, lambda size, pieces: seen.append((size, [len(p) for p in pieces]))
                                       or "taken")
    assert (status, answer) == (True, "taken") and store_module.PIECE_BYTES == PIECE_BYTES
    assert seen == [(stated, [PIECE_BYTES, PIECE_BYTES, 524288])] and response.amounts == [PIECE_BYTES]
    assert response.ends == ["close", "release"]
    assert store.get_file_content_bytes("b", NAME) == (True, data)
