"""What the pynithy securelock's store service (src/swift_stream_service.py)
takes as the store not having answered, over its own client and a stand-in
of the store on a loopback port (tests/store_server.py).

An answer of status 499, or of 500 or above, is no answer on every call,
whatever its body says, and so is a 200 of a put, a read or a presence check
of an object that carries no ETag, or an empty one, as a store that is ending
gives it with nothing done; a bucket's answers carry no ETag and keep their
meaning. A read whose bytes end before the length its answer names raises,
read whole or in pieces. A refusal (403) and an absence (404) stay the S3
errors they are. Each such outcome leaves the service as an exception, so
that answered.until_answered makes the call again: a put then stands with
the bytes given, in one request or in parts, one the store took before it
answered 499 with the same bytes; and what is logged is the call and the
class of the outcome alone."""
import importlib
import io
import logging
import sys
from types import SimpleNamespace

import pytest
from minio.error import S3Error

from tests.f_session_support import CHALLENGE, ORDER_ID, PIECE_BYTES, SRC
from tests.store_server import KINDS, Cut, Ending, Error, Text, serving

BUCKET = "etny-suite-v3"
DATA = b"the object's bytes"
# Above the most bytes the client puts in one request.
LARGE = bytes(range(256)) * (5 * 1024 * 4) + b"the second part"

# The wrong answers of a request: what the store answers, by a name of it.
STATUSES = {
    "499": Error(499, "ClientDisconnected"),
    "500": Error(500, "InternalError"),
    "501": Error(501, "NotImplemented"),
    "503": Error(503, "XMinioServerNotInitialized"),
    "503 over a text": Text(503, "http: Server closed"),
    "500 that names NoSuchKey": Error(500, "NoSuchKey"),
    "503 that names AccessDenied": Error(503, "AccessDenied"),
}
NO_ETAG = {"200 with no ETag": Ending(), "200 with an empty ETag": Ending('""')}


def _in_pieces(service, name):
    return service.read_object(BUCKET, name, lambda stated, pieces: (stated, b"".join(pieces)))


# The service's calls on an object: the request each makes, the call over the
# object `name`, and its outcome where the store holds the object, or took it.
CALLS = {
    "a read": ("get", lambda service, name: service.get_file_content_bytes(BUCKET, name), (True, DATA)),
    "a read in pieces": ("get", _in_pieces, (True, (len(DATA), DATA))),
    "a presence check": ("stat", lambda service, name: service.is_object_in_bucket(BUCKET, name),
                         (True, f"held exists inside {BUCKET}.")),
    "a put": ("put", lambda service, name: service.put_file_content(BUCKET, name, "", io.BytesIO(DATA)),
              (True, f"held is successfully uploaded to bucket {BUCKET}.")),
}
# The service's calls by the name of the outcome's call in what it raises.
NAMED = {"get": "the read of held", "stat": "the presence check of held", "put": "the put of held"}


@pytest.fixture
def s(monkeypatch):
    """answered and the store service imported anew, answered's sleeps kept
    in `sleeps`; `client(server)` a service of its own over `server`."""
    monkeypatch.syspath_prepend(str(SRC))
    for name in ("answered", "swift_stream_service", "securelock_probe"):
        monkeypatch.delitem(sys.modules, name, raising=False)
    modules = {name: importlib.import_module(name) for name in ("answered", "swift_stream_service", "securelock_probe")}
    sleeps = []
    monkeypatch.setattr(modules["answered"], "time", SimpleNamespace(sleep=sleeps.append))
    return SimpleNamespace(sleeps=sleeps, **modules, client=lambda server: modules[
        "swift_stream_service"].SwiftStreamService(server.endpoint, "access", "secret"))


def _raised(call):
    """The exception `call` ends in; no S3 error leaves the service."""
    with pytest.raises(Exception) as error:
        call()
    assert not isinstance(error.value, S3Error)
    return error.value


def _code(answer):
    """The S3 error code of an answer (False, the S3 error)."""
    assert answer[0] is False and isinstance(answer[1], S3Error), answer
    return answer[1].code


# ------------------------------------------------------------------ one call, one wrong answer

# What the client raises itself of an answer it reads no S3 error in: a text,
# and a head's status, whose answer has no body.
CLIENT_S_OWN = {("get", "503 over a text"): "InvalidResponseError", ("put", "503 over a text"): "InvalidResponseError",
                **{("stat", name): "ServerError" for name in STATUSES if name != "501"}}


@pytest.mark.parametrize("wrong", sorted({**STATUSES, **NO_ETAG}))
@pytest.mark.parametrize("call", sorted(CALLS))
def test_a_wrong_answer_is_no_answer_and_the_next_call_gives_the_store_s(s, call, wrong):
    kind, ask, right = CALLS[call]
    with serving(BUCKET, {} if kind == "put" else {"held": DATA}) as server:
        server.wrong[kind] = [{**STATUSES, **NO_ETAG}[wrong]]
        service = s.client(server)
        error = _raised(lambda: ask(service, "held"))
        assert type(error).__name__ == CLIENT_S_OWN.get((kind, wrong), "NoAnswer")
        if isinstance(error, s.answered.NoAnswer):
            assert str(error) == NAMED[kind]
        assert ("held" in server.objects) is (kind != "put"), "a wrong answer of a put stands for nothing stored"
        assert ask(service, "held") == right
        assert server.objects["held"] == DATA
        assert [asked for asked, _ in server.requests] == ["location", kind, kind]


@pytest.mark.parametrize("wrong", sorted(NO_ETAG))
@pytest.mark.parametrize("call", ["a presence check", "a read", "a read in pieces"])
def test_an_answer_of_an_absent_object_without_an_etag_is_neither_the_object_nor_its_absence(s, call, wrong):
    kind, ask, _ = CALLS[call]
    with serving(BUCKET) as server:
        server.wrong[kind] = [NO_ETAG[wrong]]
        service = s.client(server)
        assert isinstance(_raised(lambda: ask(service, "held")), s.answered.NoAnswer)
        assert _code(ask(service, "held")) == "NoSuchKey"


@pytest.mark.parametrize("wrong", sorted({**STATUSES, **NO_ETAG}))
@pytest.mark.parametrize("call", sorted(CALLS))
def test_a_wrong_answer_of_the_bucket_s_location_is_no_answer_of_the_call_that_asks_it_first(s, call, wrong):
    kind, ask, right = CALLS[call]
    with serving(BUCKET, {"held": DATA}) as server:
        server.wrong["location"] = [{**STATUSES, **NO_ETAG}[wrong]]
        service = s.client(server)
        error = _raised(lambda: ask(service, "held"))
        assert type(error).__name__ == {"503 over a text": "InvalidResponseError", "200 with no ETag": "ParseError",
                                        "200 with an empty ETag": "ParseError"}.get(wrong, "NoAnswer")
        assert ask(service, "held") == right
        assert [asked for asked, _ in server.requests] == ["location", "location", kind]


@pytest.mark.parametrize("call", sorted(CALLS))
def test_a_refusal_stays_a_refusal_and_an_absent_bucket_an_absence(s, call):
    kind, ask, _ = CALLS[call]
    with serving(BUCKET, {"held": DATA}) as server:
        server.wrong[kind] = [Error(403, "AccessDenied")]
        assert _code(ask(s.client(server), "held")) == "AccessDenied"
    with serving(BUCKET, standing=False) as server:
        assert _code(ask(s.client(server), "held")) == "NoSuchBucket"


# ------------------------------------------------------------------ a bucket

@pytest.mark.parametrize("wrong", sorted(STATUSES))
@pytest.mark.parametrize("kind", ["location", "bucket", "creation"])
def test_a_bucket_s_answer_of_such_a_status_is_no_answer(s, kind, wrong):
    with serving(BUCKET, standing=kind == "location") as server:
        server.wrong[kind] = [STATUSES[wrong]]
        service = s.client(server)
        if kind != "location":
            # The location of a bucket the store does not hold is its absence.
            service.client._region_map[BUCKET] = "us-east-1"
        error = _raised(lambda: service.create_bucket(BUCKET))
        client_s_own = ("ServerError" if kind == "bucket" and wrong != "501"
                        else "InvalidResponseError" if wrong == "503 over a text" else "NoAnswer")
        assert type(error).__name__ == client_s_own
        if client_s_own == "NoAnswer":
            assert str(error) == f"the creation of the bucket {BUCKET}"
        assert service.create_bucket(BUCKET) == (
            (False, f"Bucket, {BUCKET} already exists!") if kind == "location"
            else (True, f"Bucket, {BUCKET} successfully created!"))
        assert server.standing


def test_a_bucket_s_answers_without_an_etag_keep_their_meaning_and_its_refusal_is_a_refusal(s):
    with serving(BUCKET) as server:
        service = s.client(server)
        assert service.create_bucket(BUCKET) == (False, f"Bucket, {BUCKET} already exists!")
        for kind in ("bucket", "creation"):
            server.standing = kind == "bucket"
            server.wrong[kind] = [Error(403, "AccessDenied")]
            service.client._region_map[BUCKET] = "us-east-1"
            assert _code(service.create_bucket(BUCKET)) == "AccessDenied"


@pytest.mark.parametrize("kind", ["bucket", "creation"])
def test_a_put_after_a_bucket_answered_for_with_nothing_done_is_made_again_from_the_bucket(s, kind):
    with serving(BUCKET, standing=False) as server:
        server.wrong[kind] = [Ending()]
        service = s.client(server)
        service.client._region_map[BUCKET] = "us-east-1"
        s.answered.until_answered(lambda: s.answered.taken(service, BUCKET, "held", DATA), "the put of held", attempts=2)
        assert server.objects == {"held": DATA} and server.standing
        assert s.sleeps == [1]


# ------------------------------------------------------------------ a read that ends partway

@pytest.mark.parametrize("size, cut", [(4096, 3503), (4096, 0), (2 * PIECE_BYTES + 5, PIECE_BYTES + 7),
                                       (2 * PIECE_BYTES + 5, 2 * PIECE_BYTES), (2 * PIECE_BYTES + 5, 2 * PIECE_BYTES + 4)])
@pytest.mark.parametrize("call", ["whole", "in pieces"])
def test_a_read_that_ends_before_the_length_its_answer_names_raises(s, call, size, cut):
    data = bytes(index % 251 for index in range(size))
    given, ended = [], []

    def take(stated, pieces):
        assert stated == size
        for piece in pieces:
            given.append(piece)
        ended.append("the pieces ended")
        return b"".join(given)

    def ask():
        return (service.get_file_content_bytes(BUCKET, "held") if call == "whole"
                else service.read_object(BUCKET, "held", take))

    with serving(BUCKET, {"held": data}) as server:
        server.wrong["get"] = [Cut(cut)]
        service = s.client(server)
        assert type(_raised(ask)).__name__ == "ProtocolError"
        taken = b"".join(given)
        assert ended == [] and len(taken) <= cut and taken == data[:len(taken)]
        given.clear()
        read = ask()
        assert read == (True, data)


# ------------------------------------------------------------------ the call made again

def test_each_call_is_made_again_over_every_wrong_answer_in_turn_and_logs_the_call_and_the_class_alone(s, caplog):
    a, wrongs = s.answered, [*NO_ETAG.values(), *STATUSES.values()]
    calls = {"get": [lambda service: a.stored(service, BUCKET, "held"),
                     lambda service: a.streamed(service, BUCKET, "held", lambda stated, pieces: b"".join(pieces))],
             "stat": [lambda service: a.present(service, BUCKET, "held")],
             "put": [lambda service: a.taken(service, BUCKET, "held", DATA)]}
    answers = {"get": DATA, "stat": True, "put": None}
    for kind, asked in calls.items():
        for ask in asked:
            with serving(BUCKET, {"held": DATA}) as server, caplog.at_level(logging.DEBUG):
                caplog.clear()
                s.sleeps.clear()
                server.wrong[kind] = list(wrongs)
                service = s.client(server)
                assert a.until_answered(lambda: ask(service), NAMED[kind], attempts=len(wrongs) + 1) == answers[kind]
                assert server.wrong[kind] == [] and server.objects == {"held": DATA}
            assert s.sleeps == [1] * len(wrongs)
            classes = [CLIENT_S_OWN.get((kind, name), "NoAnswer") for name in (*NO_ETAG, *STATUSES)]
            assert [record.getMessage() for record in caplog.records if record.name == "root"] == [
                f"{NAMED[kind]} not answered (attempt {attempt}): {name}" for attempt, name in enumerate(classes, 1)]


# The securelock's calls, and the requests each is refused at below: the
# bucket's location, which the client asks first, the bucket's presence and
# the call's own.
MADE_AGAIN = {
    "a read": (("location", "get"), lambda a, service: a.stored(service, BUCKET, "held"), DATA),
    "a read in pieces": (("location", "get"), lambda a, service: a.streamed(
        service, BUCKET, "held", lambda stated, pieces: b"".join(pieces)), DATA),
    "a presence check": (("location", "stat"), lambda a, service: a.present(service, BUCKET, "held"), True),
    "a put": (("location", "bucket", "put"), lambda a, service: a.taken(service, BUCKET, "held", DATA), None),
    "a put in parts": (("start", "part", "end"), lambda a, service: a.taken(service, BUCKET, "held", LARGE), None),
}


@pytest.mark.parametrize("call, kind", [(call, kind) for call in sorted(MADE_AGAIN) for kind in MADE_AGAIN[call][0]])
def test_a_call_the_store_refuses_is_made_again_every_second_until_it_is_answered(s, caplog, call, kind):
    """A refusal (403) ends no call of answered.until_answered, which has no
    bound of its own: the call is made again until the store answers it. Five
    requests are refused, one of each attempt; of the upload's two parts,
    which the client puts at once, one or both."""
    _, ask, right = MADE_AGAIN[call]
    with serving(BUCKET, {"held": DATA}) as server, caplog.at_level(logging.WARNING):
        server.wrong[kind] = [Error(403, "AccessDenied")] * 5
        service = s.client(server)
        assert s.answered.until_answered(lambda: ask(s.answered, service), call) == right
        held = server.objects["held"] == (LARGE if call == "a put in parts" else DATA)
        assert held and server.wrong[kind] == []
    refused = len(s.sleeps)
    assert refused in ((3, 4, 5) if kind == "part" else (5,)) and s.sleeps == [1] * refused
    assert [record.getMessage() for record in caplog.records if record.name == "root"] == [
        f"{call} not answered (attempt {attempt}): NoAnswer" for attempt in range(1, refused + 1)]


def test_an_absence_answered_after_a_wrong_answer_is_the_absence(s):
    with serving(BUCKET) as server:
        service = s.client(server)
        for kind, ask in (("get", s.answered.stored), ("stat", s.answered.present)):
            server.wrong[kind] = [Ending(), Error(500, "NoSuchKey")]
            answer = s.answered.until_answered(lambda: ask(service, BUCKET, "held"), "the call", attempts=3)
            assert answer is (None if kind == "get" else False) and server.wrong[kind] == []


def test_a_put_the_store_took_and_answered_499_is_made_again_with_the_same_bytes(s):
    with serving(BUCKET) as server:
        server.wrong["put"] = [Error(499, "ClientDisconnected", done=True)]
        service = s.client(server)
        assert isinstance(_raised(lambda: s.answered.taken(service, BUCKET, "held", DATA)), s.answered.NoAnswer)
        assert server.objects == {"held": DATA}
        s.answered.taken(service, BUCKET, "held", DATA)
        assert server.objects == {"held": DATA}
        assert [kind for kind, _ in server.requests].count("put") == 2


def test_a_beat_whose_answer_carries_no_etag_is_logged_as_not_written_and_the_next_beat_is_put(s, caplog):
    beat = s.securelock_probe.HEARTBEAT_OBJECT
    with serving(BUCKET) as server, caplog.at_level(logging.ERROR):
        server.wrong["put"] = [Ending(), Error(499, "ClientDisconnected")]
        probe = s.securelock_probe.SecurelockProbe(
            SimpleNamespace(etny_bucket=BUCKET, swift_stream_service=s.client(server)), CHALLENGE, ORDER_ID)
        assert (probe.beat(), beat in server.objects) == (1, False)
        assert (probe.beat(), beat in server.objects) == (2, False)
        assert (probe.beat(), beat in server.objects) == (3, True)
    assert caplog.messages == ["heartbeat 1 not written: NoAnswer", "heartbeat 2 not written: NoAnswer"]


# ------------------------------------------------------------------ an upload in parts

# The requests of an upload in parts, each with a wrong answer of it, and the
# class of what the service's put then raises. The part answered with nothing
# stored is one the upload's end names by an empty ETag, which the store
# answers InvalidPart; the end the store took before it answered 499 leaves
# the client's abort no upload, NoSuchUpload.
IN_PARTS = {
    ("start", Ending()): "ParseError",
    ("start", Error(499, "ClientDisconnected")): "NoAnswer",
    ("start", Error(500, "InternalError")): "NoAnswer",
    ("start", Error(503, "SlowDown")): "NoAnswer",
    ("part", Ending()): "NoAnswer",
    ("part", Error(499, "ClientDisconnected")): "NoAnswer",
    ("part", Error(500, "InternalError")): "NoAnswer",
    ("part", Error(503, "SlowDown")): "NoAnswer",
    ("end", Ending()): "ParseError",
    ("end", Error(200, "InternalError")): "NoAnswer",
    ("end", Error(499, "ClientDisconnected")): "NoAnswer",
    ("end", Error(499, "ClientDisconnected", done=True)): "NoAnswer",
    ("end", Error(500, "InternalError")): "NoAnswer",
    ("end", Error(503, "SlowDown")): "NoAnswer",
    ("end", Text(503, "http: Server closed")): "InvalidResponseError",
}


@pytest.mark.parametrize("kind, wrong", sorted(IN_PARTS, key=str), ids=lambda value: str(value).replace(" ", ""))
def test_a_put_in_parts_one_of_whose_requests_is_answered_wrongly_is_no_put_and_is_made_again_whole(s, kind, wrong):
    with serving(BUCKET) as server:
        server.wrong[kind] = [wrong]
        service = s.client(server)
        error = _raised(lambda: service.put_file_content(BUCKET, "held", "", io.BytesIO(LARGE)))
        assert type(error).__name__ == IN_PARTS[kind, wrong]
        assert ("held" in server.objects) is getattr(wrong, "done", False) and server.wrong[kind] == []
        server.wrong[kind] = [wrong]
        s.answered.until_answered(lambda: s.answered.taken(service, BUCKET, "held", LARGE), "the put of held", attempts=2)
        stands = server.objects["held"] == LARGE
        assert stands, "the object is the bytes given"
        assert s.sleeps == [1]
        # The client ends an upload it gave up by its abort; an end of status
        # 200 is no failure to it, whatever its body, and the upload stays.
        assert len(server.uploads) == (2 if getattr(wrong, "status", None) == 200 else 0)


@pytest.mark.parametrize("wrong", [Ending(), Error(499, "ClientDisconnected"), Error(503, "SlowDown")],
                         ids=["200", "499", "503"])
def test_a_put_in_parts_whose_abort_is_answered_wrongly_too_is_no_answer(s, wrong):
    with serving(BUCKET) as server:
        server.wrong.update(end=[Error(500, "InternalError")], abort=[wrong])
        service = s.client(server)
        error = _raised(lambda: service.put_file_content(BUCKET, "held", "", io.BytesIO(LARGE)))
        assert isinstance(error, s.answered.NoAnswer) and str(error) == "the put of held"
        assert server.wrong == {"end": [], "abort": []} and server.objects == {}


def test_the_stand_in_answers_every_kind_of_request(s):
    with serving(BUCKET, standing=False) as server:
        service = s.client(server)
        server.wrong["end"] = [Error(500, "InternalError")]
        s.answered.until_answered(lambda: s.answered.taken(service, BUCKET, "held", LARGE), "the put of held", attempts=2)
        assert service.is_object_in_bucket(BUCKET, "held")[0] and service.get_file_content_bytes(BUCKET, "held")[0]
        assert service.put_file_content(BUCKET, "held", "", io.BytesIO(DATA))[0]
        assert {kind for kind, _ in server.requests} == set(KINDS)
